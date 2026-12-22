pub(in crate::runtime) use ripdpi_proxy_runtime_adapter::failure::{
    BlockSignal as RuntimeBlockSignal, ClassifiedFailure as RuntimeClassifiedFailure,
    FailureAction as RuntimeFailureAction, FailureClass as RuntimeFailureClass, FailureStage as RuntimeFailureStage,
    FreezeStallPoint as RuntimeFreezeStallPoint, ProbeResult as RuntimeProbeResult,
    StallDirection as RuntimeStallDirection, classify_probe_connect_error as runtime_classify_probe_connect_error,
    classify_probe_read_error as runtime_classify_probe_read_error,
    classify_probe_tls_response as runtime_classify_probe_tls_response,
    classify_probe_write_error as runtime_classify_probe_write_error,
};
pub(in crate::runtime::state) use ripdpi_proxy_runtime_adapter::failure::{
    block_signal_from_failure as runtime_block_signal_from_failure, classify_quic_probe as runtime_classify_quic_probe,
    classify_relay_connection_freeze as runtime_classify_relay_connection_freeze,
    classify_strategy_execution_failure as runtime_classify_strategy_execution_failure,
    classify_transport_error as runtime_classify_transport_error,
};
pub(in crate::runtime::state) use ripdpi_proxy_runtime_adapter::model::decision::{
    DnsTamperingEvidence as RuntimeDnsTamperingEvidence,
    classify_response_failure as runtime_classify_response_failure,
    response_requires_dns_tampering_evidence as runtime_response_requires_dns_tampering_evidence,
};
