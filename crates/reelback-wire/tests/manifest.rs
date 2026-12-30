//! Protocol comparison and canonicalization oracles.
#![cfg(feature = "alloc")]
use reelback_wire::{
    ComponentId, ComponentSchema, FieldDesc, FieldKind, ManifestEvent, ManifestLayout,
    ManifestMismatch::*, ProtocolManifest, SchemaError, SchemaTable,
};

fn event(id: u16) -> ManifestEvent {
    ManifestEvent {
        id,
        name: format!("event{id}"),
        payload_version: 1,
    }
}
fn layout(id: u16) -> ManifestLayout {
    ManifestLayout {
        id,
        name: format!("layout{id}"),
        required_components: vec![ComponentId(3), ComponentId(id.into()), ComponentId(3)],
    }
}
fn manifest(ids: [u16; 2]) -> ProtocolManifest {
    const FIELDS: &[FieldDesc] = &[FieldDesc::new("target", FieldKind::EntityRef)];
    let mut table = SchemaTable::new();
    for id in ids {
        let schema = ComponentSchema::new("Actor", id, FIELDS)
            .unwrap()
            .with_id(ComponentId(id.into()));
        table.register(schema).unwrap();
    }
    let mut result = ProtocolManifest::from_schemas(7, &table);
    for id in ids {
        result.add_event(event(id)).unwrap();
        result.add_layout(layout(id)).unwrap();
    }
    result
}

#[test]
fn fingerprint_is_canonical_for_public_vectors_and_nested_sets() {
    let a = manifest([1, 3]);
    let mut b = manifest([3, 1]);
    assert_eq!(a, b);
    assert_eq!(b.components[0].word_count, 2);
    assert_eq!(b.components[0].field_count, 1);
    assert_eq!(
        b.layouts[0].required_components,
        [ComponentId(1), ComponentId(3)]
    );
    assert_eq!(b.layouts[1].required_components, [ComponentId(3)]);
    b.components.reverse();
    b.events.reverse();
    b.layouts.reverse();
    b.layouts[1] = layout(1);
    assert_eq!(a.fingerprint(), b.fingerprint());
    assert!(a.diff(&b).is_empty());
    assert_eq!(
        a.fingerprint(),
        [
            30, 189, 37, 220, 91, 71, 153, 188, 70, 244, 95, 116, 241, 185, 185, 65, 125, 218, 6,
            177, 222, 20, 58, 6, 226, 21, 115, 50, 243, 50, 160, 207
        ]
    );
}

#[test]
fn duplicate_registrations_are_atomic() {
    let mut m = manifest([1, 3]);
    let before = m.clone();
    assert_eq!(m.add_event(event(1)), Err(SchemaError::DuplicateEvent(1)));
    assert_eq!(
        m.add_layout(layout(3)),
        Err(SchemaError::DuplicateLayout(3))
    );
    assert_eq!(m, before);
}

#[test]
fn diff_is_typed_ordered_and_remote_relative() {
    let a = manifest([1, 3]);
    let mut b = manifest([3, 2]);
    b.protocol_version = 8;
    b.components[1].schema_hash[31] ^= 1;
    b.events[1].payload_version = 2;
    b.layouts[1].required_components.push(ComponentId(2));
    assert_ne!(a.fingerprint(), b.fingerprint());
    assert_eq!(
        a.diff(&b),
        vec![
            ProtocolVersion {
                local: 7,
                remote: 8
            },
            MissingComponent {
                id: ComponentId(1),
                name: "Actor".into()
            },
            ExtraComponent {
                id: ComponentId(2),
                name: "Actor".into()
            },
            ComponentSchemaChanged {
                id: ComponentId(3),
                local_name: "Actor".into(),
                remote_name: "Actor".into()
            },
            MissingEvent {
                id: 1,
                name: "event1".into()
            },
            ExtraEvent {
                id: 2,
                name: "event2".into()
            },
            EventVersionChanged {
                id: 3,
                local_name: "event3".into(),
                remote_name: "event3".into(),
                local: 1,
                remote: 2
            },
            MissingLayout {
                id: 1,
                name: "layout1".into()
            },
            ExtraLayout {
                id: 2,
                name: "layout2".into()
            },
            LayoutComponentsChanged {
                id: 3,
                local_name: "layout3".into(),
                remote_name: "layout3".into(),
                local: vec![ComponentId(3)],
                remote: vec![ComponentId(2), ComponentId(3)]
            },
        ]
    );
}

#[test]
fn every_contract_change_alters_both_digest_and_diagnostics() {
    let a = manifest([1, 3]);
    let changes: &[fn(&mut ProtocolManifest)] = &[
        |m| m.protocol_version += 1,
        |m| m.components[0].name.push('X'),
        |m| m.components[0].field_count += 1,
        |m| m.components[0].word_count += 1,
        |m| m.components[0].schema_hash[0] ^= 1,
        |m| m.events[0].name.push('X'),
        |m| m.events[0].payload_version += 1,
        |m| m.layouts[0].name.push('X'),
        |m| m.layouts[0].required_components.clear(),
    ];
    for change in changes {
        let mut b = a.clone();
        change(&mut b);
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.diff(&b).len(), 1);
    }
}
