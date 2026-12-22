#[test]
fn compiled_geosite_descriptor_matches_contract() {
    let descriptor = include_bytes!(concat!(env!("OUT_DIR"), "/geosite.proto.pb"));
    let contract = include_bytes!("../../../../contract-fixtures/runtime/geosite.proto.pb");
    assert_eq!(descriptor.as_slice(), contract.as_slice());
}
