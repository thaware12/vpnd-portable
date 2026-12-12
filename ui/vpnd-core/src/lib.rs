#![forbid(unsafe_code)]

pub mod admin;
pub mod config;
pub mod desktop;
pub mod master;
pub mod paths;
pub mod rpc;
pub mod theme;

pub use admin::{
    AdminError, ImportProfileResult, MasterCommandResult, RemoveProfileResult,
    RestartServiceResult, ResyncDesktopResult, ServicePolicyResult, ValidateProfileResult,
    VpndAdmin, WriteAutostartResult, WriteConfigResult,
};
pub use config::{
    ConfigError, DEFAULT_MULTI_INSTANCE_APPS, EmergencyNicScope, RESERVED_ROUTE_NAMES,
    SEPARATED_SERVICE_LABEL, SKIP_SYSTEM_APP_IDS, SYSTEM_CRITICAL_LABEL, SingleInstancePolicy,
    VpndConfig, validate_app_id, validate_autostart_map, validate_direct_dns_entry,
    validate_multi_instance_app, validate_port_str, validate_profile_name,
    validate_service_unit_name, validate_terminal_spec,
};
pub use desktop::{
    AutostartDesktopEntry, DesktopAppEntry, discover_autostart_apps, discover_autostart_apps_from,
    discover_desktop_apps, discover_desktop_apps_from,
};
pub use master::{MasterSnapshot, MasterStateKind, read_master_snapshot, read_master_snapshot_at};
pub use paths::{
    InstallPrefix, current_install_prefix, is_trusted_executable_in_dirs, is_trusted_system_bin,
    ordered_prefixes_for, prefix_from_exe_path, resolve_existing_system_bin,
    resolve_existing_system_bin_with_prefix, resolve_pkexec_bin, resolve_system_bin,
};
pub use rpc::{
    ActiveUnit, ConfigSnapshot, ContainerInfo, ContainerRuntimeInfo, DaemonDiag, DaemonState,
    DetailsBody, DetailsResponse, DiagnosticsBody, DiagnosticsSnapshot, DnsDiag, EndpointAddr,
    ExternalSnapshot, ExternalVpnInfo, ExternalWarning, FirewallDiag, FirewallSetsDiag,
    HostLinkInfo, HostRouteInfo, MasterDiag, MasterDiagState, MissingDirectCgroup, OrphanNetns,
    PeerMeta, ProfileMeta, ProfilesSnapshot, ReloadResponse, RpcError, RuntimeDiag,
    ServicePolicyInfo, ServicesSnapshot, StateMutationResponse, StatusResponse,
    SystemCriticalServiceInfo, TunnelStats, VpndClient,
};
pub use theme::{
    MAX_THEME_TOML_BYTES, RgbaColor, THEME_SCHEMA_VERSION, ThemeAppearance, ThemeColors,
    ThemeConfig, ThemeError, ThemeMeta, ThemeSurface, ThemeTypography, ValidatedTheme,
};
