//! Wasm32 WebTransport and WebSocket drivers binding their Sans-IO cores to the embedded
//! zero-COOP/COEP Dedicated Web Worker using `Transferable` `ArrayBuffer` `postMessage` (ADR-0003).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use js_sys::{Array, ArrayBuffer, Object, Reflect, Uint8Array};
use reelback_core::{
    ClientTransport, ClientTransportEvent, DisconnectReason, Lane, OutboundMessage, PayloadLimits,
    PollBudget, PollOutcome, RejectedMessage, SendError, Timestamp, TransportCapabilities,
    TransportTelemetry,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::wasm_bindgen;
use web_sys::{Blob, BlobPropertyBag, MessageEvent, Url, Worker, WorkerOptions, WorkerType};

use crate::WORKER_SCRIPT_SOURCE;
use crate::state::{
    BrowserCore, PageVisibility, WebSocketWebConfig, WebSocketWebCore, WebTransportWebConfig,
    WebTransportWebCore, WebTransportWebError, WorkerCommand, WorkerEvent,
};

// Compare timestamps across Window and Worker without rounding IPC time to whole milliseconds.
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;
    #[wasm_bindgen(thread_local_v2, js_namespace = performance, js_name = timeOrigin)]
    static TIME_ORIGIN: f64;
}

/// WebTransport client with a dedicated QUIC session.
pub type WebTransportWebDriver = BrowserDriver<false>;
/// WebSocket client with a single ordered connection.
pub type WebSocketWebDriver = BrowserDriver<true>;

/// Browser Wasm32 [`ClientTransport`] backed by a Dedicated Web Worker.
///
/// Intentionally `!Send` (permitted by `reelback_core::ClientTransport`) so browser DOM/Worker
/// handles live directly on the Wasm32 main thread with zero `SharedArrayBuffer` or COOP/COEP
/// headers.
pub struct BrowserDriver<const WS: bool> {
    core: Rc<RefCell<BrowserCore<WS>>>,
    worker: Worker,
    blob_url: Option<String>,
    disconnect_posted: bool,
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_error: Closure<dyn FnMut(JsValue)>,
    _on_message_error: Closure<dyn FnMut(MessageEvent)>,
}

macro_rules! browser_constructors {
    ($driver:ty, $core:ty, $config:ty) => {
        impl $driver {
            /// Spawn the embedded Worker from a Blob URL.
            pub fn connect(
                url: String,
                auth_payload: Vec<u8>,
                config: $config,
            ) -> Result<Self, WebTransportWebError> {
                Self::spawn_embedded(<$core>::connect(url, auth_payload, config)?)
            }

            /// Use a caller-hosted same-origin script for CSP policies that disallow Blob URLs.
            pub fn connect_with_worker_url(
                worker_script_url: &str,
                url: String,
                auth_payload: Vec<u8>,
                config: $config,
            ) -> Result<Self, WebTransportWebError> {
                Self::spawn_with_script_url(
                    worker_script_url,
                    None,
                    <$core>::connect(url, auth_payload, config)?,
                )
            }
        }
    };
}

browser_constructors!(
    WebTransportWebDriver,
    WebTransportWebCore,
    WebTransportWebConfig
);
browser_constructors!(WebSocketWebDriver, WebSocketWebCore, WebSocketWebConfig);

impl<const WS: bool> BrowserDriver<WS> {
    fn spawn_embedded(core: BrowserCore<WS>) -> Result<Self, WebTransportWebError> {
        let parts = Array::of1(&JsValue::from_str(WORKER_SCRIPT_SOURCE));
        let bag = BlobPropertyBag::new();
        bag.set_type("text/javascript");
        let blob = Blob::new_with_str_sequence_and_options(&parts, &bag)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))?;
        let blob_url = Url::create_object_url_with_blob(&blob)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))?;
        match Self::spawn_with_script_url(&blob_url, Some(blob_url.clone()), core) {
            Ok(driver) => Ok(driver),
            Err(err) => {
                let _ = Url::revoke_object_url(&blob_url);
                Err(err)
            }
        }
    }

    fn spawn_with_script_url(
        script_url: &str,
        blob_url: Option<String>,
        core_inner: BrowserCore<WS>,
    ) -> Result<Self, WebTransportWebError> {
        let opts = WorkerOptions::new();
        opts.set_type(WorkerType::Classic);
        let worker = Worker::new_with_options(script_url, &opts)
            .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))?;

        let core = Rc::new(RefCell::new(core_inner));

        let core_rx = Rc::clone(&core);
        let worker_rx = worker.clone();
        let on_message = Closure::wrap(Box::new(move |ev: MessageEvent| {
            if let Some(parsed) = parse_worker_event(&ev.data()) {
                let mut state = core_rx.borrow_mut();
                if let Some(ack) = state.handle_callback(parsed)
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
            core_err.borrow_mut().process_worker_event(
                WorkerEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::ConnectFailed,
                    ),
                },
                Timestamp::ZERO,
            );
        }) as Box<dyn FnMut(JsValue)>);
        worker.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let core_merr = Rc::clone(&core);
        let on_message_error = Closure::wrap(Box::new(move |_ev: MessageEvent| {
            core_merr.borrow_mut().process_worker_event(
                WorkerEvent::Disconnected {
                    reason: DisconnectReason::TransportFault(
                        reelback_core::TransportFaultKind::IoError,
                    ),
                },
                Timestamp::ZERO,
            );
        }) as Box<dyn FnMut(MessageEvent)>);
        worker.set_onmessageerror(Some(on_message_error.as_ref().unchecked_ref()));

        let mut driver = Self {
            core,
            worker,
            blob_url,
            disconnect_posted: false,
            _on_message: on_message,
            _on_error: on_error,
            _on_message_error: on_message_error,
        };
        driver.pump_commands()?;
        Ok(driver)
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

    fn notify_page_visibility(&mut self, visible: bool, now: Timestamp) {
        self.core.borrow_mut().notify_page_visibility(visible, now);
        let _ = self.pump_commands();
    }

    fn pump_commands(&mut self) -> Result<(), WebTransportWebError> {
        let mut state = self.core.borrow_mut();
        let max_outbound_commands = state.max_outbound_commands;
        if let Err(err) = state.post_commands(|cmd| {
            post_worker_command(&self.worker, cmd, max_outbound_commands)?;
            if matches!(cmd, WorkerCommand::Disconnect { .. }) {
                self.disconnect_posted = true;
            }
            Ok(())
        }) {
            state.ipc_failed();
            self.worker.terminate();
            return Err(err);
        }
        Ok(())
    }
}

impl<const WS: bool> Drop for BrowserDriver<WS> {
    fn drop(&mut self) {
        self.worker.set_onmessage(None);
        self.worker.set_onerror(None);
        self.worker.set_onmessageerror(None);
        // An explicit disconnect owns its close code and the Worker finishes its own shutdown.
        if !self.disconnect_posted {
            // terminate() discards queued commands, so an implicit drop is abortive.
            self.worker.terminate();
        }
        if let Some(url) = self.blob_url.take() {
            let _ = Url::revoke_object_url(&url);
        }
    }
}

impl<const WS: bool> ClientTransport for BrowserDriver<WS> {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let _ = self.pump_commands();
        let mut outcome = self.core.borrow_mut().poll_client(now, events, budget);
        if self.pump_commands().is_err() {
            outcome.has_pending_work = true;
            outcome.blocked_event_min_bytes = None;
        }
        outcome
    }

    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if self.pump_commands().is_err() {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        let prepared = self.core.borrow_mut().prepare_send(message, now)?;
        if let Some(message) = prepared {
            // Transfer directly without silent drop: if Worker IPC fails, return ownership!
            let remaining_us = self.core.borrow().remaining_us(&message, now);
            if post_worker_send(&self.worker, message.lane, remaining_us, &message.payload).is_err()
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
        }
        Ok(())
    }

    fn capabilities(&self) -> Option<TransportCapabilities> {
        self.core.borrow().capabilities()
    }

    fn payload_limits(&self) -> Option<PayloadLimits> {
        self.core.borrow().payload_limits()
    }

    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        self.core.borrow().telemetry(now)
    }

    fn flush(&mut self, now: Timestamp) {
        let _ = self.pump_commands();
        self.core.borrow_mut().flush(now);
    }

    fn disconnect(&mut self, reason: DisconnectReason) {
        self.core.borrow_mut().disconnect(reason);
        let _ = self.pump_commands();
    }

    fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        self.notify_page_visibility(visible, now);
    }

    fn take_resync_needed(&mut self) -> bool {
        self.take_foreground_resync_needed()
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
    remaining_us: Option<u64>,
    payload: &[u8],
) -> Result<(), WebTransportWebError> {
    let obj = Object::new();
    let transfer = Array::new();
    set_prop(&obj, "type", &JsValue::from_str("send"))?;
    set_prop(&obj, "lane", &JsValue::from_f64(f64::from(lane as u8)))?;

    if let Some(us) = remaining_us {
        set_prop(&obj, "remainingMs", &JsValue::from_f64(us as f64 / 1000.0))?;
        // Window and Worker have different performance time origins.
        set_prop(
            &obj,
            "postedAtMs",
            &JsValue::from_f64(TIME_ORIGIN.with(|origin| *origin) + performance_now()),
        )?;
    }
    let u8_view = Uint8Array::from(payload);
    let buf = u8_view.buffer();
    set_prop(&obj, "payload", &buf)?;
    transfer.push(&buf);
    worker
        .post_message_with_transfer(&obj, &transfer)
        .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))
}

fn post_disconnect(worker: &Worker, code: u16) -> Result<(), WebTransportWebError> {
    let obj = Object::new();
    set_prop(&obj, "type", &JsValue::from_str("disconnect"))?;
    set_prop(&obj, "code", &JsValue::from_f64(f64::from(code)))?;
    worker
        .post_message(&obj)
        .map_err(|e| WebTransportWebError::BrowserError(js_err(e)))
}

fn post_worker_command(
    worker: &Worker,
    cmd: &WorkerCommand,
    max_outbound_commands: usize,
) -> Result<(), WebTransportWebError> {
    let obj = Object::new();
    let transfer = Array::new();
    match cmd {
        WorkerCommand::Connect {
            url,
            max_reliable_message,
            preferred_bulk_chunk,
            initial_rx_credits,
            handshake_timeout_ms,
            auth_payload,
            ..
        }
        | WorkerCommand::ConnectWebSocket {
            url,
            max_reliable_message,
            preferred_bulk_chunk,
            initial_rx_credits,
            handshake_timeout_ms,
            auth_payload,
            ..
        } => {
            set_prop(&obj, "type", &JsValue::from_str("connect"))?;
            set_prop(&obj, "url", &JsValue::from_str(url))?;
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
                "initialRxCredits",
                &JsValue::from_f64(*initial_rx_credits as f64),
            )?;
            set_prop(
                &obj,
                "handshakeTimeoutMs",
                &JsValue::from_f64(f64::from(*handshake_timeout_ms)),
            )?;
            let auth_buf = Uint8Array::from(auth_payload.as_slice()).buffer();
            set_prop(&obj, "authPayload", &auth_buf)?;
            transfer.push(&auth_buf);
            if let WorkerCommand::Connect {
                bulk_streams,
                keepalive_interval_ms,
                write_stall_timeout_ms,
                server_certificate_hashes,
                ..
            } = cmd
            {
                set_prop(
                    &obj,
                    "bulkStreams",
                    &JsValue::from_f64(f64::from(*bulk_streams)),
                )?;
                set_prop(
                    &obj,
                    "keepaliveIntervalMs",
                    &JsValue::from_f64(f64::from(*keepalive_interval_ms)),
                )?;
                set_prop(
                    &obj,
                    "writeStallTimeoutMs",
                    &JsValue::from_f64(f64::from(*write_stall_timeout_ms)),
                )?;
                let hashes_arr = Array::new();
                for h in server_certificate_hashes {
                    let h_u8 = Uint8Array::from(h.as_slice());
                    let h_buf = h_u8.buffer();
                    hashes_arr.push(&h_buf);
                    transfer.push(&h_buf);
                }
                set_prop(&obj, "serverCertificateHashes", &hashes_arr)?;
            } else if let WorkerCommand::ConnectWebSocket {
                max_unreliable_payload,
                ws_backpressure_bytes,
                ws_write_stall_timeout_ms,
                ..
            } = cmd
            {
                set_prop(&obj, "transport", &JsValue::from_str("websocket"))?;
                set_prop(
                    &obj,
                    "maxOutboundCommands",
                    &JsValue::from_f64(max_outbound_commands as f64),
                )?;
                set_prop(
                    &obj,
                    "maxUnreliable",
                    &JsValue::from_f64(*max_unreliable_payload as f64),
                )?;
                set_prop(
                    &obj,
                    "wsBackpressureBytes",
                    &JsValue::from_f64(*ws_backpressure_bytes as f64),
                )?;
                set_prop(
                    &obj,
                    "wsWriteStallTimeoutMs",
                    &JsValue::from_f64(f64::from(*ws_write_stall_timeout_ms)),
                )?;
            }
        }
        WorkerCommand::Send {
            lane,
            remaining_us,
            payload,
        } => {
            return post_worker_send(worker, *lane, *remaining_us, payload);
        }
        WorkerCommand::GrantRxCredit { count } => {
            set_prop(&obj, "type", &JsValue::from_str("rx_credit"))?;
            set_prop(&obj, "count", &JsValue::from_f64(*count as f64))?;
        }
        WorkerCommand::SetVisibility { hidden } => {
            set_prop(&obj, "type", &JsValue::from_str("visibility"))?;
            set_prop(&obj, "hidden", &JsValue::from_bool(*hidden))?;
        }
        WorkerCommand::Disconnect { code } => return post_disconnect(worker, *code),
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
    Lane::from_u8(u8::try_from(raw).ok()?)
}

fn decode_worker_fault(code: u16) -> reelback_core::TransportFaultKind {
    use reelback_core::TransportFaultKind;
    match code {
        1 => TransportFaultKind::ConnectFailed,
        6 | 7 => TransportFaultKind::HandshakeFailed,
        10 | 12 | 13 => TransportFaultKind::IoError,
        11 | 15 => TransportFaultKind::ProtocolViolation,
        22 => TransportFaultKind::IngressOverflow,
        426 => TransportFaultKind::ProtocolMismatch,
        other => TransportFaultKind::from_wire_code(other),
    }
}

fn parse_worker_event(data: &JsValue) -> Option<WorkerEvent> {
    let kind = get_str(data, "type")?;
    match kind.as_str() {
        "connected" => Some(WorkerEvent::Connected {
            bulk_streams: u8::try_from(get_u64(data, "bulkStreams")?).unwrap_or(0),
            max_reliable_message: usize::try_from(get_u64(data, "maxReliable")?).unwrap_or(0),
            max_unreliable_payload: usize::try_from(get_u64(data, "maxUnreliable")?).unwrap_or(0),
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
        "ws_closing" => Some(WorkerEvent::WsClosing),
        "rx_bytes_ack" => Some(WorkerEvent::PeerReceivedBytes {
            ts_us: get_u64(data, "tsUs")?,
            bytes: u64::try_from(Reflect::get(data, &JsValue::from_str("bytes")).ok()?).ok()?,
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
            let code = u16::try_from(get_u64(data, "code").unwrap_or(0)).unwrap_or(0);
            let reason = match sub.as_str() {
                "server_full"
                    if code == reelback_core::SERVER_FULL_CODE
                        && get_str(data, "marker")
                            .as_deref()
                            .is_some_and(reelback_core::is_server_full_close_reason) =>
                {
                    DisconnectReason::ServerFull
                }
                "auth_rejected" => DisconnectReason::auth_rejected(code),
                "timed_out" => DisconnectReason::TimedOut,
                "local_close" => DisconnectReason::LocalClose(code),
                "remote_close" => DisconnectReason::RemoteClose(code),
                _ => DisconnectReason::TransportFault(decode_worker_fault(code)),
            };
            Some(WorkerEvent::Disconnected { reason })
        }
        _ => None,
    }
}
