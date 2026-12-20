#![forbid(unsafe_code)]

pub mod admin;
pub mod config;
pub mod desktop;
pub mod master;
pub mod paths;
pub mod rpc;
pub mod theme;

pub use admin::{
    AdminError, ApplyPresetsResult, DIRECT_TERMINAL_FALLBACKS, EndpointResolution,
    ImportProfileResult, MasterCommandResult, RemoveProfileResult, ReresolveEndpointResult,
    RestartServiceResult, ResyncDesktopResult, ServicePolicyResult, SetupCommandResult,
    ValidateProfileResult, VpndAdmin, WriteAutostartResult, WriteConfigResult,
    copy_text_cli_fallback, resolve_direct_terminal, resolve_direct_terminal_with,
};
pub use config::{
    ConfigError, DEFAULT_MULTI_INSTANCE_APPS, EmergencyNicScope, PortSpec, RESERVED_ROUTE_NAMES,
    SEPARATED_DIRECT_ONLY_LABEL, SEPARATED_SERVICE_LABEL, SKIP_SYSTEM_APP_IDS,
    SYSTEM_CRITICAL_LABEL, ServiceClass, SingleInstancePolicy, VpndConfig, classify_service_unit,
    format_port_spec_list, parse_port_spec_list_text, validate_app_id, validate_autostart_map,
    validate_direct_dns_entry, validate_multi_instance_app, validate_port_str,
    validate_profile_name, validate_service_policy, validate_service_unit_name,
    validate_terminal_spec,
};
pub use desktop::{
    AutostartDesktopEntry, DesktopAppEntry, discover_autostart_apps, discover_autostart_apps_from,
    discover_desktop_apps, discover_desktop_apps_from,
};
pub use master::{
    MasterSnapshot, MasterStateKind, read_master_snapshot, read_master_snapshot_at,
    read_master_snapshot_with_activation,
};
pub use paths::{
    InstallPrefix, current_install_prefix, is_trusted_executable_in_dirs, is_trusted_system_bin,
    ordered_prefixes_for, prefix_from_exe_path, resolve_existing_system_bin,
    resolve_existing_system_bin_with_prefix, resolve_pkexec_bin, resolve_system_bin,
};
pub use rpc::{
    ActiveUnit, AppPresetInfo, BlockedServiceEvent, ConfigSnapshot, ContainerInfo,
    ContainerRuntimeInfo, DaemonDiag, DaemonState, DetailsBody, DetailsResponse, DetectedPortInfo,
    DiagnosticsBody, DiagnosticsSnapshot, DnsDiag, EndpointAddr, ExternalSnapshot, ExternalVpnInfo,
    ExternalWarning, FirewallDiag, FirewallSetsDiag, HostLinkInfo, HostRouteInfo,
    LocalNetworkIpsSnapshot, MasterDiag, MasterDiagState, MissingDirectCgroup,
    OfflineProfilesCache, OrphanNetns, PeerMeta, ProfileMeta, ProfilesSnapshot, ReloadResponse,
    RpcError, RuntimeDiag, ServicePolicyInfo, ServicesSnapshot, StateMutationResponse,
    StatusResponse, SystemActivationState, SystemCriticalServiceInfo, TunnelStats, VpndClient,
    probe_local_network_ips, probe_system_activation_state, probe_system_activation_state_at,
    read_notify_blocked_services_setting, read_notify_blocked_services_setting_at,
    read_offline_config_files, read_offline_config_files_at, read_offline_profiles_cache,
    read_offline_profiles_cache_at,
};
pub use theme::{
    MAX_THEME_TOML_BYTES, RgbaColor, THEME_SCHEMA_VERSION, ThemeAppearance, ThemeColors,
    ThemeConfig, ThemeError, ThemeMeta, ThemeSurface, ThemeTypography, ValidatedTheme,
};
