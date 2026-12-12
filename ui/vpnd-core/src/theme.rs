use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

pub const THEME_SCHEMA_VERSION: u32 = 2;
pub const THEME_V1_SCHEMA_VERSION: u32 = 1;
pub const MAX_THEME_TOML_BYTES: usize = 16_384;

pub const MIN_CORNER_RADIUS_PX: f32 = 8.0;
pub const MAX_CORNER_RADIUS_PX: f32 = 20.0;
pub const DEFAULT_CORNER_RADIUS_PX: f32 = 12.0;

pub const MIN_FONT_SIZE_PX: f32 = 11.0;
pub const MAX_FONT_SIZE_PX: f32 = 15.0;
pub const DEFAULT_FONT_SIZE_PX: f32 = 13.0;

pub const MIN_WINDOW_OPACITY: f32 = 0.75;
pub const MAX_WINDOW_OPACITY: f32 = 1.0;
pub const DEFAULT_WINDOW_OPACITY: f32 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub fn parse_hex(raw: &str) -> Result<Self, ThemeError> {
        let s = raw.trim();
        let hex = s
            .strip_prefix('#')
            .ok_or_else(|| ThemeError::Validation(format!("Color '{raw}' must start with '#'")))?;
        if hex.len() != 6 && hex.len() != 8 {
            return Err(ThemeError::Validation(format!(
                "Color '{raw}' must be #RRGGBB or #RRGGBBAA"
            )));
        }
        let byte = |idx: usize| -> Result<u8, ThemeError> {
            u8::from_str_radix(&hex[idx..idx + 2], 16)
                .map_err(|_| ThemeError::Validation(format!("Invalid hex digits in color '{raw}'")))
        };
        let r = byte(0)?;
        let g = byte(2)?;
        let b = byte(4)?;
        let a = if hex.len() == 8 { byte(6)? } else { 255 };
        Ok(Self { r, g, b, a })
    }

    pub fn to_hex(self) -> String {
        if self.a == 255 {
            self.to_hex_rgb()
        } else {
            format!("#{:02X}{:02X}{:02X}{:02X}", self.r, self.g, self.b, self.a)
        }
    }

    pub fn to_hex_rgb(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn with_opacity(self, opacity: f32) -> Self {
        let clamped = opacity.clamp(0.0, 1.0);
        let scaled = ((self.a as f32) * clamped).round().clamp(0.0, 255.0) as u8;
        Self { a: scaled, ..self }
    }

    pub fn with_alpha_u8(self, a: u8) -> Self {
        Self { a, ..self }
    }

    pub fn mix(self, other: Self, weight_other: f32) -> Self {
        let t = weight_other.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        let ch = |a: u8, b: u8| -> u8 {
            ((a as f32) * inv + (b as f32) * t)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Self {
            r: ch(self.r, other.r),
            g: ch(self.g, other.g),
            b: ch(self.b, other.b),
            a: ch(self.a, other.a),
        }
    }

    pub fn relative_luminance(self) -> f32 {
        fn lin(c: u8) -> f32 {
            let v = (c as f32) / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeAppearance {
    #[default]
    Dark,
    Light,
}

impl ThemeAppearance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeDensity {
    #[default]
    Comfortable,
    Compact,
}

impl ThemeDensity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Comfortable => "comfortable",
            Self::Compact => "compact",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ThemeAccent {
    #[default]
    Blue,
    Indigo,
    Emerald,
    Amber,
    Graphite,
    CustomHex(String),
}

impl ThemeAccent {
    pub fn parse(raw: &str) -> Result<Self, ThemeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ThemeError::Validation(
                "accent must not be empty (expected blue|indigo|emerald|amber|graphite or #RRGGBB)"
                    .to_owned(),
            ));
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "blue" => Ok(Self::Blue),
            "indigo" => Ok(Self::Indigo),
            "emerald" => Ok(Self::Emerald),
            "amber" => Ok(Self::Amber),
            "graphite" => Ok(Self::Graphite),
            _ if trimmed.starts_with('#') => {
                let parsed = RgbaColor::parse_hex(trimmed)?;
                Ok(Self::CustomHex(parsed.to_hex_rgb()))
            }
            _ => Err(ThemeError::Validation(format!(
                "Invalid accent '{raw}' (expected blue|indigo|emerald|amber|graphite or #RRGGBB)"
            ))),
        }
    }

    pub fn from_v1_hex(raw: &str) -> Result<Self, ThemeError> {
        let parsed = RgbaColor::parse_hex(raw)?;
        let rgb = parsed.to_hex_rgb();
        match rgb.as_str() {
            "#0A84FF" | "#007AFF" => Ok(Self::Blue),
            "#5E5CE6" | "#5856D6" => Ok(Self::Indigo),
            "#30D158" | "#28CD41" | "#1E9E49" | "#26B94E" => Ok(Self::Emerald),
            "#FF9F0A" | "#D97706" | "#E08600" => Ok(Self::Amber),
            "#8E8E93" | "#636366" => Ok(Self::Graphite),
            _ => Ok(Self::CustomHex(rgb)),
        }
    }

    pub fn key(&self) -> &str {
        match self {
            Self::Blue => "blue",
            Self::Indigo => "indigo",
            Self::Emerald => "emerald",
            Self::Amber => "amber",
            Self::Graphite => "graphite",
            Self::CustomHex(_) => "custom",
        }
    }

    pub fn as_toml_str(&self) -> &str {
        match self {
            Self::Blue => "blue",
            Self::Indigo => "indigo",
            Self::Emerald => "emerald",
            Self::Amber => "amber",
            Self::Graphite => "graphite",
            Self::CustomHex(hex) => hex.as_str(),
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::Blue => "Blue".to_owned(),
            Self::Indigo => "Indigo".to_owned(),
            Self::Emerald => "Emerald".to_owned(),
            Self::Amber => "Amber".to_owned(),
            Self::Graphite => "Graphite".to_owned(),
            Self::CustomHex(hex) => hex.clone(),
        }
    }

    fn resolve_pair(&self, mode: ThemeAppearance) -> (RgbaColor, RgbaColor) {
        match (self, mode) {
            (Self::Blue, ThemeAppearance::Dark) => (
                RgbaColor::rgb(0x0A, 0x84, 0xFF),
                RgbaColor::rgb(0x40, 0x9C, 0xFF),
            ),
            (Self::Blue, ThemeAppearance::Light) => (
                RgbaColor::rgb(0x00, 0x7A, 0xFF),
                RgbaColor::rgb(0x00, 0x62, 0xCC),
            ),
            (Self::Indigo, ThemeAppearance::Dark) => (
                RgbaColor::rgb(0x5E, 0x5C, 0xE6),
                RgbaColor::rgb(0x7D, 0x7A, 0xFF),
            ),
            (Self::Indigo, ThemeAppearance::Light) => (
                RgbaColor::rgb(0x58, 0x56, 0xD6),
                RgbaColor::rgb(0x45, 0x43, 0xB5),
            ),
            (Self::Emerald, ThemeAppearance::Dark) => (
                RgbaColor::rgb(0x26, 0xB9, 0x4E),
                RgbaColor::rgb(0x38, 0xD4, 0x62),
            ),
            (Self::Emerald, ThemeAppearance::Light) => (
                RgbaColor::rgb(0x1E, 0x9E, 0x49),
                RgbaColor::rgb(0x17, 0x80, 0x3A),
            ),
            (Self::Amber, ThemeAppearance::Dark) => (
                RgbaColor::rgb(0xE0, 0x86, 0x00),
                RgbaColor::rgb(0xF5, 0x9E, 0x0B),
            ),
            (Self::Amber, ThemeAppearance::Light) => (
                RgbaColor::rgb(0xC9, 0x6A, 0x00),
                RgbaColor::rgb(0xA6, 0x56, 0x00),
            ),
            (Self::Graphite, ThemeAppearance::Dark) => (
                RgbaColor::rgb(0x7C, 0x7F, 0x87),
                RgbaColor::rgb(0x96, 0x9A, 0xA3),
            ),
            (Self::Graphite, ThemeAppearance::Light) => (
                RgbaColor::rgb(0x5C, 0x60, 0x6A),
                RgbaColor::rgb(0x46, 0x4A, 0x52),
            ),
            (Self::CustomHex(hex), mode) => {
                let base = RgbaColor::parse_hex(hex).unwrap_or(RgbaColor::rgb(0x0A, 0x84, 0xFF));
                let hover = match mode {
                    ThemeAppearance::Dark => base.mix(RgbaColor::rgb(255, 255, 255), 0.18),
                    ThemeAppearance::Light => base.mix(RgbaColor::rgb(0, 0, 0), 0.16),
                };
                (base, hover)
            }
        }
    }
}

impl Serialize for ThemeAccent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_toml_str())
    }
}

impl<'de> Deserialize<'de> for ThemeAccent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

// Legacy v1 structs preserved so ui/vpnd-core/src/lib.rs exports remain intact and
// existing Phase 3 ~/.config/vpnd-manager/theme.toml files load gracefully.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeMeta {
    pub name: String,
    pub appearance: ThemeAppearance,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeColors {
    pub window_bg: String,
    pub sidebar_bg: String,
    pub card_bg: String,
    pub card_hover_bg: String,
    pub border_subtle: String,
    pub text_primary: String,
    pub text_secondary: String,
    pub text_muted: String,
    pub accent: String,
    pub accent_hover: String,
    pub status_ok: String,
    pub status_warn: String,
    pub status_err: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeSurface {
    pub window_opacity: f32,
    pub sidebar_opacity: f32,
    pub card_opacity: f32,
    pub backdrop_blur_px: f32,
    pub window_radius_px: f32,
    pub card_radius_px: f32,
    pub border_width_px: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeTypography {
    pub base_font_size_px: f32,
    pub compact_density: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThemeConfigV1 {
    schema_version: u32,
    meta: ThemeMeta,
    colors: ThemeColors,
    surface: ThemeSurface,
    typography: ThemeTypography,
}

fn default_schema_version() -> u32 {
    THEME_SCHEMA_VERSION
}

fn default_corner_radius() -> f32 {
    DEFAULT_CORNER_RADIUS_PX
}

fn default_font_size() -> f32 {
    DEFAULT_FONT_SIZE_PX
}

fn default_glass_accents() -> bool {
    true
}

fn default_window_opacity() -> f32 {
    DEFAULT_WINDOW_OPACITY
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub mode: ThemeAppearance,
    #[serde(default)]
    pub accent: ThemeAccent,
    #[serde(default = "default_corner_radius")]
    pub corner_radius: f32,
    #[serde(default)]
    pub density: ThemeDensity,
    #[serde(default = "default_font_size")]
    pub font_size: f32,
    #[serde(default = "default_glass_accents")]
    pub glass_accents: bool,
    #[serde(default = "default_window_opacity")]
    pub window_opacity: f32,
    #[serde(skip)]
    pub legacy_colors: Option<ThemeColors>,
    #[serde(skip)]
    pub legacy_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedTheme {
    pub window_bg: RgbaColor,
    pub sidebar_bg: RgbaColor,
    pub card_bg: RgbaColor,
    pub card_elevated_bg: RgbaColor,
    pub card_hover_bg: RgbaColor,
    pub input_bg: RgbaColor,
    pub glass_pill_bg: RgbaColor,
    pub border_subtle: RgbaColor,
    pub border_strong: RgbaColor,
    pub rim_highlight: RgbaColor,
    pub shadow_color: RgbaColor,
    pub text_primary: RgbaColor,
    pub text_secondary: RgbaColor,
    pub text_muted: RgbaColor,
    pub accent: RgbaColor,
    pub accent_hover: RgbaColor,
    pub accent_soft: RgbaColor,
    pub on_accent: RgbaColor,
    pub status_ok: RgbaColor,
    pub status_warn: RgbaColor,
    pub status_err: RgbaColor,
    pub window_radius_px: f32,
    pub card_radius_px: f32,
    pub control_radius_px: f32,
    pub backdrop_blur_px: f32,
    pub border_width_px: f32,
    pub base_font_size_px: f32,
    pub compact_density: bool,
    pub glass_accents: bool,
    pub is_dark: bool,
    pub window_opacity: f32,
    pub corner_radius: f32,
    pub accent_key: String,
    pub theme_name: String,
    pub mode_label: String,
    pub density_label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedTheme {
    pub config: ThemeConfig,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum ThemeError {
    Io(std::io::Error),
    TooLarge { max_bytes: usize },
    InvalidFileType,
    Parse(String),
    Validation(String),
}

impl std::fmt::Display for ThemeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "Theme I/O error: {err}"),
            Self::TooLarge { max_bytes } => {
                write!(
                    f,
                    "theme.toml exceeds maximum allowed size ({max_bytes} bytes)"
                )
            }
            Self::InvalidFileType => write!(f, "Theme path is not a regular file"),
            Self::Parse(msg) => write!(f, "Invalid theme.toml syntax: {msg}"),
            Self::Validation(msg) => write!(f, "Invalid theme configuration: {msg}"),
        }
    }
}

impl std::error::Error for ThemeError {}

impl From<std::io::Error> for ThemeError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self::macos_dark_default()
    }
}

impl ThemeConfig {
    pub fn macos_dark_default() -> Self {
        Self {
            schema_version: THEME_SCHEMA_VERSION,
            mode: ThemeAppearance::Dark,
            accent: ThemeAccent::Blue,
            corner_radius: DEFAULT_CORNER_RADIUS_PX,
            density: ThemeDensity::Comfortable,
            font_size: DEFAULT_FONT_SIZE_PX,
            glass_accents: true,
            window_opacity: DEFAULT_WINDOW_OPACITY,
            legacy_colors: None,
            legacy_name: None,
        }
    }

    pub fn macos_light_default() -> Self {
        Self {
            mode: ThemeAppearance::Light,
            ..Self::macos_dark_default()
        }
    }

    pub fn clear_legacy_overrides(&mut self) {
        self.legacy_colors = None;
        self.legacy_name = None;
    }

    pub fn from_toml_str(raw: &str) -> Result<ValidatedTheme, ThemeError> {
        if raw.len() > MAX_THEME_TOML_BYTES {
            return Err(ThemeError::TooLarge {
                max_bytes: MAX_THEME_TOML_BYTES,
            });
        }
        if raw.contains('\0') {
            return Err(ThemeError::Validation(
                "NUL byte is not allowed in theme.toml".to_owned(),
            ));
        }

        let value: toml::Value =
            toml::from_str(raw).map_err(|e| ThemeError::Parse(e.to_string()))?;
        let table = value.as_table().ok_or_else(|| {
            ThemeError::Validation("theme.toml root must be a TOML table".to_owned())
        })?;

        let schema_version = match table.get("schema_version") {
            Some(v) => v.as_integer().ok_or_else(|| {
                ThemeError::Validation("schema_version must be an integer".to_owned())
            })?,
            None => {
                if table.contains_key("meta") || table.contains_key("colors") {
                    i64::from(THEME_V1_SCHEMA_VERSION)
                } else {
                    i64::from(THEME_SCHEMA_VERSION)
                }
            }
        };

        if schema_version == i64::from(THEME_V1_SCHEMA_VERSION) {
            let v1: ThemeConfigV1 =
                toml::from_str(raw).map_err(|e| ThemeError::Parse(e.to_string()))?;
            return v1.into_v2();
        }
        if schema_version == i64::from(THEME_SCHEMA_VERSION) {
            let mut parsed: ThemeConfig =
                toml::from_str(raw).map_err(|e| ThemeError::Parse(e.to_string()))?;
            parsed.schema_version = THEME_SCHEMA_VERSION;
            return parsed.validate_and_clamp();
        }

        Err(ThemeError::Validation(format!(
            "Unsupported schema_version {schema_version} (expected {THEME_SCHEMA_VERSION} or {THEME_V1_SCHEMA_VERSION})"
        )))
    }

    pub fn to_toml_string(&self) -> Result<String, ThemeError> {
        let validated = self.clone().validate_and_clamp()?;
        toml::to_string_pretty(&validated.config).map_err(|e| ThemeError::Parse(e.to_string()))
    }

    pub fn load_from_file(path: &Path) -> Result<ValidatedTheme, ThemeError> {
        let file = fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(ThemeError::InvalidFileType);
        }
        if meta.len() > MAX_THEME_TOML_BYTES as u64 {
            return Err(ThemeError::TooLarge {
                max_bytes: MAX_THEME_TOML_BYTES,
            });
        }
        let mut buf = Vec::with_capacity(meta.len().min(MAX_THEME_TOML_BYTES as u64) as usize);
        file.take((MAX_THEME_TOML_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_THEME_TOML_BYTES {
            return Err(ThemeError::TooLarge {
                max_bytes: MAX_THEME_TOML_BYTES,
            });
        }
        if buf.contains(&0) {
            return Err(ThemeError::Validation(
                "NUL byte is not allowed in theme.toml".to_owned(),
            ));
        }
        let text = String::from_utf8(buf)
            .map_err(|_| ThemeError::Validation("theme.toml must be valid UTF-8".to_owned()))?;
        Self::from_toml_str(&text)
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), ThemeError> {
        let content = self.to_toml_string()?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| {
                ThemeError::Validation("Target path must include a filename".to_owned())
            })?;
        let pid = std::process::id();
        let mut tmp_path = None;
        for attempt in 0..32u32 {
            let candidate: PathBuf = parent.join(format!(".{file_name}.{pid}.{attempt}.tmp"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut f) => {
                    if let Err(err) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
                        let _ = fs::remove_file(&candidate);
                        return Err(ThemeError::Io(err));
                    }
                    tmp_path = Some(candidate);
                    break;
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(ThemeError::Io(err)),
            }
        }
        let tmp = tmp_path.ok_or_else(|| {
            ThemeError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "Could not allocate temporary theme export file",
            ))
        })?;
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(ThemeError::Io(err));
        }
        Ok(())
    }

    pub fn validate_and_clamp(mut self) -> Result<ValidatedTheme, ThemeError> {
        if self.schema_version != THEME_SCHEMA_VERSION {
            return Err(ThemeError::Validation(format!(
                "Unsupported schema_version {} (expected {THEME_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        let mut warnings = Vec::new();

        if let ThemeAccent::CustomHex(ref hex) = self.accent {
            let parsed = RgbaColor::parse_hex(hex)?;
            let normalized = parsed.to_hex_rgb();
            if parsed.a != 255 {
                warnings.push("accent alpha stripped to opaque #RRGGBB".to_owned());
            }
            self.accent = ThemeAccent::CustomHex(normalized);
        }

        self.corner_radius = clamp_finite(
            "corner_radius",
            self.corner_radius,
            MIN_CORNER_RADIUS_PX,
            MAX_CORNER_RADIUS_PX,
            &mut warnings,
        )?;
        self.font_size = clamp_finite(
            "font_size",
            self.font_size,
            MIN_FONT_SIZE_PX,
            MAX_FONT_SIZE_PX,
            &mut warnings,
        )?;
        self.window_opacity = clamp_finite(
            "window_opacity",
            self.window_opacity,
            MIN_WINDOW_OPACITY,
            MAX_WINDOW_OPACITY,
            &mut warnings,
        )?;

        Ok(ValidatedTheme {
            config: self,
            warnings,
        })
    }

    pub fn resolve(&self) -> ResolvedTheme {
        let is_dark = self.mode == ThemeAppearance::Dark;
        let corner = self
            .corner_radius
            .clamp(MIN_CORNER_RADIUS_PX, MAX_CORNER_RADIUS_PX);
        let font = self.font_size.clamp(MIN_FONT_SIZE_PX, MAX_FONT_SIZE_PX);
        let win_alpha = self
            .window_opacity
            .clamp(MIN_WINDOW_OPACITY, MAX_WINDOW_OPACITY);

        let window_radius_px = (corner + 4.0).clamp(10.0, 24.0);
        let card_radius_px = corner;
        let control_radius_px = (corner * 0.68).clamp(6.0, 12.0);
        let backdrop_blur_px = if self.glass_accents { 18.0 } else { 0.0 };

        let (mut accent, mut accent_hover) = self.accent.resolve_pair(self.mode);
        let (
            mut window_bg,
            mut sidebar_bg,
            mut card_bg,
            mut card_elevated_bg,
            mut card_hover_bg,
            mut input_bg,
            mut glass_pill_bg,
            mut border_subtle,
            border_strong,
            rim_highlight,
            shadow_color,
            mut text_primary,
            mut text_secondary,
            mut text_muted,
            mut status_ok,
            mut status_warn,
            mut status_err,
        ) = if is_dark {
            (
                RgbaColor::rgb(0x16, 0x17, 0x1B),
                RgbaColor::rgb(0x1D, 0x1F, 0x25),
                RgbaColor::rgb(0x22, 0x24, 0x2B),
                RgbaColor::rgb(0x28, 0x2B, 0x34),
                RgbaColor::rgb(0x2E, 0x32, 0x3D),
                RgbaColor::rgb(0x19, 0x1B, 0x20),
                RgbaColor::rgba(0x26, 0x29, 0x32, 0xDB),
                RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0x17),
                RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0x2B),
                if self.glass_accents {
                    RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0x26)
                } else {
                    RgbaColor::rgba(0, 0, 0, 0)
                },
                RgbaColor::rgba(0x00, 0x00, 0x00, 0x52),
                RgbaColor::rgb(0xF3, 0xF4, 0xF6),
                RgbaColor::rgb(0xB4, 0xBA, 0xC6),
                RgbaColor::rgb(0x7F, 0x86, 0x94),
                RgbaColor::rgb(0x32, 0xD7, 0x4B),
                RgbaColor::rgb(0xFF, 0xD6, 0x0A),
                RgbaColor::rgb(0xFF, 0x45, 0x3A),
            )
        } else {
            (
                RgbaColor::rgb(0xF3, 0xF2, 0xEF),
                RgbaColor::rgb(0xEA, 0xE8, 0xE3),
                RgbaColor::rgb(0xFF, 0xFF, 0xFF),
                RgbaColor::rgb(0xF8, 0xF7, 0xF4),
                RgbaColor::rgb(0xEF, 0xEC, 0xE6),
                RgbaColor::rgb(0xF5, 0xF4, 0xF0),
                RgbaColor::rgba(0xFA, 0xF9, 0xF6, 0xE3),
                RgbaColor::rgba(0x0F, 0x17, 0x2A, 0x18),
                RgbaColor::rgba(0x0F, 0x17, 0x2A, 0x30),
                if self.glass_accents {
                    RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0xCC)
                } else {
                    RgbaColor::rgba(0, 0, 0, 0)
                },
                RgbaColor::rgba(0x0F, 0x17, 0x2A, 0x1A),
                RgbaColor::rgb(0x18, 0x18, 0x1B),
                RgbaColor::rgb(0x4B, 0x55, 0x63),
                RgbaColor::rgb(0x71, 0x71, 0x7A),
                RgbaColor::rgb(0x1E, 0x9E, 0x49),
                RgbaColor::rgb(0xC2, 0x74, 0x00),
                RgbaColor::rgb(0xD9, 0x2D, 0x20),
            )
        };

        if let Some(ref legacy) = self.legacy_colors {
            let parse_fb = |raw: &str, fb: RgbaColor| RgbaColor::parse_hex(raw).unwrap_or(fb);
            window_bg = parse_fb(&legacy.window_bg, window_bg);
            sidebar_bg = parse_fb(&legacy.sidebar_bg, sidebar_bg);
            card_bg = parse_fb(&legacy.card_bg, card_bg);
            card_hover_bg = parse_fb(&legacy.card_hover_bg, card_hover_bg);
            border_subtle = parse_fb(&legacy.border_subtle, border_subtle);
            text_primary = parse_fb(&legacy.text_primary, text_primary);
            text_secondary = parse_fb(&legacy.text_secondary, text_secondary);
            text_muted = parse_fb(&legacy.text_muted, text_muted);
            accent = parse_fb(&legacy.accent, accent);
            accent_hover = parse_fb(&legacy.accent_hover, accent_hover);
            status_ok = parse_fb(&legacy.status_ok, status_ok);
            status_warn = parse_fb(&legacy.status_warn, status_warn);
            status_err = parse_fb(&legacy.status_err, status_err);

            card_elevated_bg = card_bg.mix(window_bg, 0.45);
            input_bg = window_bg.mix(card_bg, 0.25);
            glass_pill_bg = card_bg.with_alpha_u8(if is_dark { 0xDB } else { 0xE3 });
        }

        // Default window_opacity = 1.0 renders 100% opaque layered surfaces across all compositors.
        // Opt-in window_opacity < 1.0 gently scales canvas/sidebar while keeping cards >= 0.94 readable.
        if win_alpha < 0.999 {
            window_bg = window_bg.with_opacity(win_alpha);
            let sidebar_alpha = (win_alpha * 0.96).max(0.75);
            sidebar_bg = sidebar_bg.with_opacity(sidebar_alpha);
            let card_alpha = (0.94 + (win_alpha - 0.75) * 0.24).clamp(0.94, 1.0);
            card_bg = card_bg.with_opacity(card_alpha);
        } else {
            window_bg = window_bg.with_alpha_u8(255);
            sidebar_bg = sidebar_bg.with_alpha_u8(255);
            card_bg = card_bg.with_alpha_u8(255);
        }

        let accent_soft = accent.with_opacity(if is_dark { 0.22 } else { 0.13 });
        let on_accent = if accent.relative_luminance() > 0.52 {
            RgbaColor::rgb(0x14, 0x16, 0x1A)
        } else {
            RgbaColor::rgb(0xFF, 0xFF, 0xFF)
        };

        let theme_name = self.legacy_name.clone().unwrap_or_else(|| {
            format!(
                "macOS {} · {}",
                self.mode.display_label(),
                self.accent.display_label()
            )
        });

        ResolvedTheme {
            window_bg,
            sidebar_bg,
            card_bg,
            card_elevated_bg,
            card_hover_bg,
            input_bg,
            glass_pill_bg,
            border_subtle,
            border_strong,
            rim_highlight,
            shadow_color,
            text_primary,
            text_secondary,
            text_muted,
            accent,
            accent_hover,
            accent_soft,
            on_accent,
            status_ok,
            status_warn,
            status_err,
            window_radius_px,
            card_radius_px,
            control_radius_px,
            backdrop_blur_px,
            border_width_px: 1.0,
            base_font_size_px: font,
            compact_density: self.density == ThemeDensity::Compact,
            glass_accents: self.glass_accents,
            is_dark,
            window_opacity: win_alpha,
            corner_radius: corner,
            accent_key: self.accent.key().to_owned(),
            theme_name,
            mode_label: self.mode.as_str().to_owned(),
            density_label: self.density.as_str().to_owned(),
        }
    }

    pub fn parsed_window_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(self.resolve().window_bg)
    }

    pub fn parsed_sidebar_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(self.resolve().sidebar_bg)
    }

    pub fn parsed_card_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(self.resolve().card_bg)
    }

    pub fn parsed_card_hover_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(self.resolve().card_hover_bg)
    }
}

impl ThemeConfigV1 {
    fn into_v2(mut self) -> Result<ValidatedTheme, ThemeError> {
        if self.schema_version != THEME_V1_SCHEMA_VERSION {
            return Err(ThemeError::Validation(format!(
                "Unsupported schema_version {} (expected {THEME_V1_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        let mut warnings = vec!["Loaded legacy v1 theme.toml (compatible mode)".to_owned()];
        self.meta.name = sanitize_theme_name(&self.meta.name, &mut warnings)?;

        self.colors.window_bg = normalize_hex(&self.colors.window_bg)?;
        self.colors.sidebar_bg = normalize_hex(&self.colors.sidebar_bg)?;
        self.colors.card_bg = normalize_hex(&self.colors.card_bg)?;
        self.colors.card_hover_bg = normalize_hex(&self.colors.card_hover_bg)?;
        self.colors.border_subtle = normalize_hex(&self.colors.border_subtle)?;
        self.colors.text_primary = normalize_hex(&self.colors.text_primary)?;
        self.colors.text_secondary = normalize_hex(&self.colors.text_secondary)?;
        self.colors.text_muted = normalize_hex(&self.colors.text_muted)?;
        self.colors.accent = normalize_hex(&self.colors.accent)?;
        self.colors.accent_hover = normalize_hex(&self.colors.accent_hover)?;
        self.colors.status_ok = normalize_hex(&self.colors.status_ok)?;
        self.colors.status_warn = normalize_hex(&self.colors.status_warn)?;
        self.colors.status_err = normalize_hex(&self.colors.status_err)?;

        let window_opacity = clamp_finite(
            "surface.window_opacity",
            self.surface.window_opacity,
            MIN_WINDOW_OPACITY,
            MAX_WINDOW_OPACITY,
            &mut warnings,
        )?;
        let corner_radius = clamp_finite(
            "surface.card_radius_px",
            self.surface.card_radius_px,
            MIN_CORNER_RADIUS_PX,
            MAX_CORNER_RADIUS_PX,
            &mut warnings,
        )?;
        let font_size = clamp_finite(
            "typography.base_font_size_px",
            self.typography.base_font_size_px,
            MIN_FONT_SIZE_PX,
            MAX_FONT_SIZE_PX,
            &mut warnings,
        )?;
        let accent = ThemeAccent::from_v1_hex(&self.colors.accent)?;
        let glass_accents =
            self.surface.backdrop_blur_px > 0.0 || self.surface.sidebar_opacity < 0.99;

        let config = ThemeConfig {
            schema_version: THEME_SCHEMA_VERSION,
            mode: self.meta.appearance,
            accent,
            corner_radius,
            density: if self.typography.compact_density {
                ThemeDensity::Compact
            } else {
                ThemeDensity::Comfortable
            },
            font_size,
            glass_accents,
            window_opacity,
            legacy_colors: Some(self.colors),
            legacy_name: Some(self.meta.name),
        };

        Ok(ValidatedTheme { config, warnings })
    }
}

fn sanitize_theme_name(raw: &str, warnings: &mut Vec<String>) -> Result<String, ThemeError> {
    let filtered: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .collect();
    if filtered.is_empty() {
        return Err(ThemeError::Validation(
            "meta.name must contain at least one safe ASCII character".to_owned(),
        ));
    }
    let truncated: String = filtered.chars().take(48).collect();
    if truncated.len() != filtered.len() {
        warnings.push("meta.name clamped to 48 characters".to_owned());
    }
    Ok(truncated)
}

fn normalize_hex(raw: &str) -> Result<String, ThemeError> {
    Ok(RgbaColor::parse_hex(raw)?.to_hex())
}

fn clamp_finite(
    field: &str,
    val: f32,
    min: f32,
    max: f32,
    warnings: &mut Vec<String>,
) -> Result<f32, ThemeError> {
    if !val.is_finite() {
        return Err(ThemeError::Validation(format!(
            "{field} must be a finite number"
        )));
    }
    let clamped = val.clamp(min, max);
    if (clamped - val).abs() > f32::EPSILON {
        warnings.push(format!(
            "{field} clamped from {val:.2} to [{min:.2}, {max:.2}] -> {clamped:.2}"
        ));
    }
    Ok(clamped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_themes_round_trip_and_are_opaque() {
        for preset in [
            ThemeConfig::macos_dark_default(),
            ThemeConfig::macos_light_default(),
        ] {
            assert_eq!(preset.schema_version, 2);
            assert_eq!(preset.window_opacity, 1.0);
            assert!(preset.glass_accents);
            let toml_text = preset.to_toml_string().expect("serialize preset");
            let parsed = ThemeConfig::from_toml_str(&toml_text).expect("parse round-trip");
            assert!(parsed.warnings.is_empty());
            assert_eq!(parsed.config, preset);

            let resolved = parsed.config.resolve();
            assert_eq!(resolved.window_bg.a, 255);
            assert_eq!(resolved.sidebar_bg.a, 255);
            assert_eq!(resolved.card_bg.a, 255);
        }
    }

    #[test]
    fn clamps_out_of_range_v2_values() {
        let raw = r#"
schema_version = 2
mode = "light"
accent = "indigo"
corner_radius = 40.0
density = "compact"
font_size = 24.0
glass_accents = false
window_opacity = 0.25
"#;
        let validated = ThemeConfig::from_toml_str(raw).unwrap();
        assert_eq!(validated.config.mode, ThemeAppearance::Light);
        assert_eq!(validated.config.accent, ThemeAccent::Indigo);
        assert_eq!(validated.config.density, ThemeDensity::Compact);
        assert_eq!(validated.config.corner_radius, MAX_CORNER_RADIUS_PX);
        assert_eq!(validated.config.font_size, MAX_FONT_SIZE_PX);
        assert_eq!(validated.config.window_opacity, MIN_WINDOW_OPACITY);
        assert!(!validated.config.glass_accents);
        assert_eq!(validated.warnings.len(), 3);

        let resolved = validated.config.resolve();
        assert_eq!(resolved.backdrop_blur_px, 0.0);
        assert_eq!(resolved.rim_highlight.a, 0);
        assert!(resolved.compact_density);
    }

    #[test]
    fn supports_all_named_accents_and_custom_hex_contrast() {
        for (name, key) in [
            ("blue", "blue"),
            ("indigo", "indigo"),
            ("emerald", "emerald"),
            ("amber", "amber"),
            ("graphite", "graphite"),
            ("#FF6B00", "custom"),
        ] {
            let raw = format!("schema_version = 2\nmode = \"dark\"\naccent = \"{name}\"\n");
            let parsed = ThemeConfig::from_toml_str(&raw).unwrap();
            assert_eq!(parsed.config.accent.key(), key);
            assert_eq!(
                parsed.config.resolve().on_accent,
                RgbaColor::rgb(255, 255, 255)
            );
        }

        let bright = "schema_version = 2\nmode = \"dark\"\naccent = \"#FFE600\"\n";
        let parsed_bright = ThemeConfig::from_toml_str(bright).unwrap();
        assert_eq!(
            parsed_bright.config.resolve().on_accent,
            RgbaColor::rgb(0x14, 0x16, 0x1A)
        );
    }

    #[test]
    fn rejects_unknown_fields_bad_accent_and_bad_schema() {
        let bad_accent = "schema_version = 2\naccent = \"javascript:alert(1)\"\n";
        assert!(ThemeConfig::from_toml_str(bad_accent).is_err());

        let unknown = format!(
            "{}\n[evil]\ncmd = \"id\"\n",
            ThemeConfig::macos_dark_default().to_toml_string().unwrap()
        );
        assert!(ThemeConfig::from_toml_str(&unknown).is_err());

        let bad_schema = "schema_version = 99\nmode = \"dark\"\n";
        assert!(ThemeConfig::from_toml_str(bad_schema).is_err());
    }

    #[test]
    fn loads_legacy_v1_theme_toml_gracefully() {
        let v1_toml = r##"
schema_version = 1

[meta]
name = "macOS Sequoia Light"
appearance = "light"

[colors]
window_bg = "#F2F4F8"
sidebar_bg = "#E6EAF2"
card_bg = "#FFFFFF"
card_hover_bg = "#F4F6FA"
border_subtle = "#0F172A1E"
text_primary = "#111827"
text_secondary = "#475569"
text_muted = "#64748B"
accent = "#007AFF"
accent_hover = "#0062CC"
status_ok = "#28CD41"
status_warn = "#FF9F0A"
status_err = "#FF3B30"

[surface]
window_opacity = 0.88
sidebar_opacity = 0.78
card_opacity = 0.84
backdrop_blur_px = 22.0
window_radius_px = 14.0
card_radius_px = 10.0
border_width_px = 1.0

[typography]
base_font_size_px = 13.0
compact_density = false
"##;
        let parsed = ThemeConfig::from_toml_str(v1_toml).expect("v1 theme loads cleanly");
        assert_eq!(parsed.config.mode, ThemeAppearance::Light);
        assert_eq!(parsed.config.accent, ThemeAccent::Blue);
        assert_eq!(parsed.config.corner_radius, 10.0);
        assert_eq!(parsed.config.font_size, 13.0);
        assert_eq!(parsed.config.window_opacity, 0.88);
        assert!(parsed.config.glass_accents);
        assert!(parsed.config.legacy_colors.is_some());

        let resolved = parsed.config.resolve();
        assert_eq!(resolved.theme_name, "macOS Sequoia Light");
        assert_eq!(resolved.accent, RgbaColor::rgb(0x00, 0x7A, 0xFF));

        // Exporting migrates cleanly to declarative v2 TOML
        let exported = parsed.config.to_toml_string().unwrap();
        assert!(exported.contains("schema_version = 2"));
        assert!(!exported.contains("[colors]"));
    }
}
