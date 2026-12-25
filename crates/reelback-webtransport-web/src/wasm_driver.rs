//! Wasm32 browser [`WebTransportWebDriver`] binding [`WebTransportWebCore`] to the embedded
//! zero-COOP/COEP Dedicated Web Worker using `Transferable` `ArrayBuffer` `postMessage` (ADR-0003).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use js_sys::{Array, ArrayBuffer, Object, Reflect, Uint8Array};
use reelback_core::{
    DisconnectReason, Lane, OutboundMessage, PayloadLimits, PollBudget, PollOutcome,
    RejectedMessage, SendError, SessionId, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use web_sys::{Blob, BlobPropertyBag, MessageEvent, Url, Worker, WorkerOptions, WorkerType};

use crate::WORKER_SCRIPT_SOURCE;
use crate::state::{
    PageVisibility, PreparedSend, WebTransportWebConfig, WebTransportWebCore, WebTransportWebError,
    WorkerCommand, WorkerEvent,
};

/// Browser Wasm32 WebTransport [`TransportDriver`] backed by a Dedicated Web Worker.
///
/// Intentionally `!Send` (permitted by `reelback_core::TransportDriver`) so browser DOM/Worker
/// handles live directly on the Wasm32 main thread with zero `SharedArrayBuffer` or COOP/COEP
/// headers.
pub struct WebTransportWebDriver {
    core: Rc<RefCell<WebTransportWebCore>>,
    worker: Worker,
    blob_url: Option<String>,
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_error: Closure<dyn FnMut(JsValue)>,
    _on_message_error: Closure<dyn FnMut(MessageEvent)>,
}

impl WebTransportWebDriver {
    /// Connects by spawning the embedded [`WORKER_SCRIPT_SOURCE`] as a `Blob` Dedicated Web Worker.
    pub fn connect(
        url: String,
        auth_payload: Vec<u8>,
        config: WebTransportWebConfig,
    ) -> Result<Self, WebTransportWebError> {
        let parts = Array::of1(&JsValue::from_str(WORKER_SCRIPT_SOURCE));
        let bag = BlobPropertyBag::new();
        bag.set_type("text/javascript");
        let blob = Blob::new_with_str_sequence_and_options(&parts, &bag)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))?;
        let blob_url = Url::create_object_url_with_blob(&blob)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))?;
        match Self::spawn_with_script_url(
            &blob_url,
            Some(blob_url.clone()),
            url,
            auth_payload,
            config,
        ) {
            Ok(driver) => Ok(driver),
            Err(err) => {
                let _ = Url::revoke_object_url(&blob_url);
                Err(err)
            }
        }
    }

    /// Connects using a caller-hosted same-origin worker script URL (for strict CSP environments
    /// that disallow `blob:` workers).
    pub fn connect_with_worker_url(
        worker_script_url: &str,
        url: String,
        auth_payload: Vec<u8>,
        config: WebTransportWebConfig,
    ) -> Result<Self, WebTransportWebError> {
        Self::spawn_with_script_url(worker_script_url, None, url, auth_payload, config)
    }

    fn spawn_with_script_url(
        script_url: &str,
        blob_url: Option<String>,
        url: String,
        auth_payload: Vec<u8>,
        config: WebTransportWebConfig,
    ) -> Result<Self, WebTransportWebError> {
        let core_inner = WebTransportWebCore::connect(url, auth_payload, config)?;
        let opts = WorkerOptions::new();
        opts.set_type(WorkerType::Classic);
        let worker = Worker::new_with_options(script_url, &opts)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))?;

        let core = Rc::new(RefCell::new(core_inner));

        let core_rx = Rc::clone(&core);
        let worker_rx = worker.clone();
        let on_message = Closure::wrap(Box::new(move |ev: MessageEvent| {
            if let Some(parsed) = parse_worker_event(&ev.data()) {
                let ack = match &parsed {
                    WorkerEvent::Message {
                        lane: Lane::UnreliableFast,
                        ..
                    } => Some("fast_ack"),
                    WorkerEvent::PayloadLimitsChanged { .. } => Some("mtu_ack"),
                    _ => None,
                };
                let mut state = core_rx.borrow_mut();
                let handled = state.push_worker_event(parsed, Timestamp::ZERO);
                if handled
                    && let Some(ack) = ack
                    && worker_rx.post_message(&JsValue::from_str(ack)).is_err()
                {
                    state.ipc_failed();
                    worker_rx.terminate();
                }
            }
        }) as Box<dyn FnMut(MessageEvent)>);
        worker.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

        let core_err = Rc::clone(&core);
        let on_error = Closure::wrap(Box::new(move |_ev: JsValue| {
            core_err.borrow_mut().push_worker_event(
                WorkerEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(20),
                },
                Timestamp::ZERO,
            );
        }) as Box<dyn FnMut(JsValue)>);
        worker.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let core_merr = Rc::clone(&core);
        let on_message_error = Closure::wrap(Box::new(move |_ev: MessageEvent| {
            core_merr.borrow_mut().push_worker_event(
                WorkerEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(21),
                },
                Timestamp::ZERO,
            );
        }) as Box<dyn FnMut(MessageEvent)>);
        worker.set_onmessageerror(Some(on_message_error.as_ref().unchecked_ref()));

        let mut driver = Self {
            core,
            worker,
            blob_url,
            _on_message: on_message,
            _on_error: on_error,
            _on_message_error: on_message_error,
        };
        driver.pump_commands()?;
        Ok(driver)
    }

    /// Assigned client [`SessionId`].
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.core.borrow().session_id()
    }

    /// Forwards browser `document.visibilityState` transitions to the resilience controller & Worker.
    pub fn set_visibility(&mut self, visibility: PageVisibility, now: Timestamp) {
        self.core.borrow_mut().set_visibility(visibility, now);
        let _ = self.pump_commands();
    }

    /// Returns `true` once after resuming from a throttled background tab to trigger `HardResync`.
    pub fn take_foreground_resync_needed(&mut self) -> bool {
        self.core.borrow_mut().take_foreground_resync_needed()
    }

    fn pump_commands(&mut self) -> Result<(), WebTransportWebError> {
        let mut state = self.core.borrow_mut();
        if let Err(err) = state.post_commands(|cmd| post_worker_command(&self.worker, cmd)) {
            state.ipc_failed();
            self.worker.terminate();
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for WebTransportWebDriver {
    fn drop(&mut self) {
        let _ = post_worker_command(&self.worker, &WorkerCommand::Disconnect { code: 0 });
        self.worker.set_onmessage(None);
        self.worker.set_onerror(None);
        self.worker.set_onmessageerror(None);
        self.worker.terminate();
        if let Some(url) = self.blob_url.take() {
            let _ = Url::revoke_object_url(&url);
        }
    }
}

impl TransportDriver for WebTransportWebDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let _ = self.pump_commands();
        let mut outcome = self.core.borrow_mut().poll(now, events, budget);
        if self.pump_commands().is_err() {
            outcome.has_pending_work = true;
            outcome.blocked_event_min_bytes = None;
        }
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        if self.pump_commands().is_err() {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let prep = self.core.borrow_mut().prepare_send(session, &message);
        match prep {
            Ok(PreparedSend::ShedWhileHidden) => Ok(()),
            Ok(PreparedSend::Dispatch) => {
                // Transfer directly without silent drop: if Worker IPC fails, return ownership!
                if post_worker_send(
                    &self.worker,
                    message.lane,
                    message.is_replaceable_snapshot,
                    &message.payload,
                )
                .is_err()
                {
                    self.core.borrow_mut().ipc_failed();
                    self.worker.terminate();
                    return Err(RejectedMessage {
                        message,
                        error: SendError::Closed,
                    });
                }
                self.core
                    .borrow_mut()
                    .record_dispatched(message.lane, message.payload.len());
                Ok(())
            }
            Err(error) => Err(RejectedMessage { message, error }),
        }
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.borrow().capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.borrow().payload_limits(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.core.borrow().telemetry(session)
    }

    fn flush(&mut self, now: Timestamp) {
        let _ = self.pump_commands();
        self.core.borrow_mut().flush(now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.core.borrow_mut().disconnect(session, reason);
        let _ = self.pump_commands();
    }
}

fn js_err(v: JsValue) -> String {
    v.as_string()
        .unwrap_or_else(|| String::from("js exception"))
}

fn set_prop(obj: &Object, key: &str, val: &JsValue) -> Result<(), WebTransportWebError> {
    Reflect::set(obj, &JsValue::from_str(key), val)
        .map(|_| ())
        .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))
}

fn post_worker_send(
    worker: &Worker,
    lane: Lane,
    is_replaceable_snapshot: bool,
    payload: &[u8],
) -> Result<(), WebTransportWebError> {
    let obj = Object::new();
    let transfer = Array::new();
    set_prop(&obj, "type", &JsValue::from_str("send"))?;
    set_prop(&obj, "lane", &JsValue::from_f64(f64::from(lane as u8)))?;
    set_prop(
        &obj,
        "isReplaceableSnapshot",
        &JsValue::from_bool(is_replaceable_snapshot),
    )?;
    let u8_view = Uint8Array::from(payload);
    let buf = u8_view.buffer();
    set_prop(&obj, "payload", &buf)?;
    transfer.push(&buf);
    worker
        .post_message_with_transfer(&obj, &transfer)
        .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))
}

fn post_worker_command(worker: &Worker, cmd: &WorkerCommand) -> Result<(), WebTransportWebError> {
    let obj = Object::new();
    let transfer = Array::new();
    match cmd {
        WorkerCommand::Connect {
            url,
            bulk_streams,
            max_reliable_message,
            preferred_bulk_chunk,
            keepalive_interval_ms,
            initial_rx_credits,
            auth_payload,
            server_certificate_hashes,
        } => {
            set_prop(&obj, "type", &JsValue::from_str("connect"))?;
            set_prop(&obj, "url", &JsValue::from_str(url))?;
            set_prop(
                &obj,
                "bulkStreams",
                &JsValue::from_f64(f64::from(*bulk_streams)),
            )?;
            set_prop(
                &obj,
                "maxReliable",
                &JsValue::from_f64(*max_reliable_message as f64),
            )?;
            set_prop(
                &obj,
                "preferredBulkChunk",
                &JsValue::from_f64(*preferred_bulk_chunk as f64),
            )?;
            set_prop(
                &obj,
                "keepaliveIntervalMs",
                &JsValue::from_f64(f64::from(*keepalive_interval_ms)),
            )?;
            set_prop(
                &obj,
                "initialRxCredits",
                &JsValue::from_f64(*initial_rx_credits as f64),
            )?;

            let auth_u8 = Uint8Array::from(auth_payload.as_slice());
            let auth_buf = auth_u8.buffer();
            set_prop(&obj, "authPayload", &auth_buf)?;
            transfer.push(&auth_buf);

            let hashes_arr = Array::new();
            for h in server_certificate_hashes {
                let h_u8 = Uint8Array::from(h.as_slice());
                let h_buf = h_u8.buffer();
                hashes_arr.push(&h_buf);
                transfer.push(&h_buf);
            }
            set_prop(&obj, "serverCertificateHashes", &hashes_arr)?;
        }
        WorkerCommand::Send {
            lane,
            is_replaceable_snapshot,
            payload,
        } => {
            return post_worker_send(worker, *lane, *is_replaceable_snapshot, payload);
        }
        WorkerCommand::GrantRxCredit { count } => {
            set_prop(&obj, "type", &JsValue::from_str("rx_credit"))?;
            set_prop(&obj, "count", &JsValue::from_f64(*count as f64))?;
        }
        WorkerCommand::SetVisibility { hidden } => {
            set_prop(&obj, "type", &JsValue::from_str("visibility"))?;
            set_prop(&obj, "hidden", &JsValue::from_bool(*hidden))?;
        }
        WorkerCommand::Disconnect { code } => {
            set_prop(&obj, "type", &JsValue::from_str("disconnect"))?;
            set_prop(&obj, "code", &JsValue::from_f64(f64::from(*code)))?;
        }
    }

    if transfer.length() > 0 {
        worker
            .post_message_with_transfer(&obj, &transfer)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))
    } else {
        worker
            .post_message(&obj)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))
    }
}

fn get_str(obj: &JsValue, key: &str) -> Option<String> {
    Reflect::get(obj, &JsValue::from_str(key))
        .ok()
        .and_then(|v| v.as_string())
}

fn get_u64(obj: &JsValue, key: &str) -> Option<u64> {
    Reflect::get(obj, &JsValue::from_str(key))
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|n| n.is_finite() && *n >= 0.0)
        .map(|n| n as u64)
}

fn parse_lane(raw: u64) -> Option<Lane> {
    match raw {
        0 => Some(Lane::UnreliableFast),
        1 => Some(Lane::ReliableBulk),
        2 => Some(Lane::ReliableOrdered),
        _ => None,
    }
}

fn parse_worker_event(data: &JsValue) -> Option<WorkerEvent> {
    let kind = get_str(data, "type")?;
    match kind.as_str() {
        "connected" => Some(WorkerEvent::Connected {
            bulk_streams: get_u64(data, "bulkStreams")? as u8,
            max_reliable_message: get_u64(data, "maxReliable")? as usize,
            max_unreliable_payload: get_u64(data, "maxUnreliable")? as usize,
            preferred_bulk_chunk: get_u64(data, "preferredBulkChunk")? as usize,
        }),
        "message" => {
            let lane = parse_lane(get_u64(data, "lane")?)?;
            let buf_val = Reflect::get(data, &JsValue::from_str("payload")).ok()?;
            let buf: ArrayBuffer = buf_val.dyn_into().ok()?;
            let u8_view = Uint8Array::new(&buf);
            let mut payload = alloc::vec![0u8; u8_view.length() as usize];
            u8_view.copy_to(&mut payload);
            Some(WorkerEvent::Message { lane, payload })
        }
        "rtt" => Some(WorkerEvent::RttSample {
            rtt_us: get_u64(data, "rttUs")?,
        }),
        "payload_limits_changed" => Some(WorkerEvent::PayloadLimitsChanged {
            max_unreliable_payload: get_u64(data, "maxUnreliable")? as usize,
        }),
        "tx_ack" => Some(WorkerEvent::TxAck {
            lane: parse_lane(get_u64(data, "lane")?)?,
            bytes: get_u64(data, "bytes")? as usize,
            delivered: Reflect::get(data, &JsValue::from_str("delivered"))
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        }),
        "app_drop" => Some(WorkerEvent::AppDrop {
            count: get_u64(data, "count").unwrap_or(1),
        }),
        "hidden_coalesced" => Some(WorkerEvent::HiddenCoalesced),
        "disconnected" => {
            let sub = get_str(data, "kind").unwrap_or_default();
            let code = get_u64(data, "code").unwrap_or(0) as u16;
            let reason = match sub.as_str() {
                "auth_rejected" => DisconnectReason::AuthRejected(code),
                "timed_out" => DisconnectReason::TimedOut,
                "local_close" => DisconnectReason::LocalClose(code),
                "remote_close" => DisconnectReason::RemoteClose(code),
                _ => DisconnectReason::TransportFault(code),
            };
            Some(WorkerEvent::Disconnected { reason })
        }
        _ => None,
    }
}
