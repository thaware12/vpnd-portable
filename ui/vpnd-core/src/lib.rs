#![forbid(unsafe_code)]

pub mod admin;
pub mod rpc;
pub mod theme;

pub use admin::{AdminError, ValidateProfileResult, VpndAdmin};
pub use rpc::{
    ActiveUnit, ConfigSnapshot, DaemonState, DetailsBody, DetailsResponse, DiagnosticsSnapshot,
    EndpointAddr, ExternalSnapshot, PeerMeta, ProfileMeta, ProfilesSnapshot, RpcError,
    StatusResponse, TunnelStats, VpndClient,
};
pub use theme::{
    MAX_THEME_TOML_BYTES, RgbaColor, THEME_SCHEMA_VERSION, ThemeAppearance, ThemeColors,
    ThemeConfig, ThemeError, ThemeMeta, ThemeSurface, ThemeTypography, ValidatedTheme,
};
