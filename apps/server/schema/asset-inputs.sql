-- The existing consumer captures only original owner work coordinates; it cannot change owner progress.
GRANT SELECT,INSERT ON rss_transactional_messaging.consumer_dead_letter TO mdm_asset_ingress_consumer;

GRANT USAGE ON SCHEMA mdm_assets,mdm_devices,mdm_compliance,mdm_scope,mdm_planning,mdm_software_deployment TO mdm_asset_ingress_consumer;

GRANT EXECUTE ON FUNCTION mdm_assets.accept_group_inputs(),mdm_devices.accept_device_inputs(),mdm_compliance.accept_compliance_inputs(),mdm_scope.accept_scope_inputs(),mdm_planning.accept_configuration_inputs(),mdm_devices.accept_control_inputs(),mdm_software_deployment.accept_deployment_inputs() TO mdm_asset_ingress_consumer;
GRANT EXECUTE ON FUNCTION mdm_scope.accept_scope_inputs() TO mdm_scope_group_consumer;
