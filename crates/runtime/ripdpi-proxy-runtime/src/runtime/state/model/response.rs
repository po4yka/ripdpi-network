#[cfg(test)]
pub(in crate::runtime) use ripdpi_proxy_runtime_adapter::model::session::TriggerEvent as RuntimeTriggerEvent;
pub(in crate::runtime) use ripdpi_proxy_runtime_adapter::response_triggers::failure_trigger_mask as runtime_failure_trigger_mask;
#[cfg(test)]
pub(in crate::runtime) use ripdpi_proxy_runtime_adapter::response_triggers::{
    response_trigger_flag as runtime_response_trigger_flag,
    response_trigger_supported as runtime_response_trigger_supported,
};
