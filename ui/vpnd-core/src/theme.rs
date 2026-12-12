use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

pub const THEME_SCHEMA_VERSION: u32 = 1;
pub const MAX_THEME_TOML_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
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
            format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
        } else {
            format!("#{:02X}{:02X}{:02X}{:02X}", self.r, self.g, self.b, self.a)
        }
    }

    pub fn with_opacity(self, opacity: f32) -> Self {
        let clamped = opacity.clamp(0.0, 1.0);
        let scaled = ((self.a as f32) * clamped).round().clamp(0.0, 255.0) as u8;
        Self { a: scaled, ..self }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeAppearance {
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
}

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
pub struct ThemeConfig {
    pub schema_version: u32,
    pub meta: ThemeMeta,
    pub colors: ThemeColors,
    pub surface: ThemeSurface,
    pub typography: ThemeTypography,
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

impl ThemeConfig {
    pub fn macos_dark_default() -> Self {
        Self {
            schema_version: THEME_SCHEMA_VERSION,
            meta: ThemeMeta {
                name: "macOS Sequoia Dark".to_owned(),
                appearance: ThemeAppearance::Dark,
            },
            colors: ThemeColors {
                window_bg: "#181B22".to_owned(),
                sidebar_bg: "#1F242E".to_owned(),
                card_bg: "#262C38".to_owned(),
                card_hover_bg: "#2E3645".to_owned(),
                border_subtle: "#FFFFFF24".to_owned(),
                text_primary: "#F5F7FA".to_owned(),
                text_secondary: "#C0C7D6".to_owned(),
                text_muted: "#8791A6".to_owned(),
                accent: "#0A84FF".to_owned(),
                accent_hover: "#409CFF".to_owned(),
                status_ok: "#30D158".to_owned(),
                status_warn: "#FFD60A".to_owned(),
                status_err: "#FF453A".to_owned(),
            },
            surface: ThemeSurface {
                window_opacity: 0.84,
                sidebar_opacity: 0.72,
                card_opacity: 0.76,
                backdrop_blur_px: 24.0,
                window_radius_px: 14.0,
                card_radius_px: 10.0,
                border_width_px: 1.0,
            },
            typography: ThemeTypography {
                base_font_size_px: 13.0,
                compact_density: false,
            },
        }
    }

    pub fn macos_light_default() -> Self {
        Self {
            schema_version: THEME_SCHEMA_VERSION,
            meta: ThemeMeta {
                name: "macOS Sequoia Light".to_owned(),
                appearance: ThemeAppearance::Light,
            },
            colors: ThemeColors {
                window_bg: "#F2F4F8".to_owned(),
                sidebar_bg: "#E6EAF2".to_owned(),
                card_bg: "#FFFFFF".to_owned(),
                card_hover_bg: "#F4F6FA".to_owned(),
                border_subtle: "#0F172A1E".to_owned(),
                text_primary: "#111827".to_owned(),
                text_secondary: "#475569".to_owned(),
                text_muted: "#64748B".to_owned(),
                accent: "#007AFF".to_owned(),
                accent_hover: "#0062CC".to_owned(),
                status_ok: "#28CD41".to_owned(),
                status_warn: "#FF9F0A".to_owned(),
                status_err: "#FF3B30".to_owned(),
            },
            surface: ThemeSurface {
                window_opacity: 0.88,
                sidebar_opacity: 0.78,
                card_opacity: 0.84,
                backdrop_blur_px: 22.0,
                window_radius_px: 14.0,
                card_radius_px: 10.0,
                border_width_px: 1.0,
            },
            typography: ThemeTypography {
                base_font_size_px: 13.0,
                compact_density: false,
            },
        }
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
        let parsed: ThemeConfig =
            toml::from_str(raw).map_err(|e| ThemeError::Parse(e.to_string()))?;
        parsed.validate_and_clamp()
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

        self.surface.window_opacity = clamp_finite(
            "surface.window_opacity",
            self.surface.window_opacity,
            0.55,
            1.0,
            &mut warnings,
        )?;
        self.surface.sidebar_opacity = clamp_finite(
            "surface.sidebar_opacity",
            self.surface.sidebar_opacity,
            0.45,
            1.0,
            &mut warnings,
        )?;
        self.surface.card_opacity = clamp_finite(
            "surface.card_opacity",
            self.surface.card_opacity,
            0.55,
            1.0,
            &mut warnings,
        )?;
        self.surface.backdrop_blur_px = clamp_finite(
            "surface.backdrop_blur_px",
            self.surface.backdrop_blur_px,
            0.0,
            48.0,
            &mut warnings,
        )?;
        self.surface.window_radius_px = clamp_finite(
            "surface.window_radius_px",
            self.surface.window_radius_px,
            0.0,
            24.0,
            &mut warnings,
        )?;
        self.surface.card_radius_px = clamp_finite(
            "surface.card_radius_px",
            self.surface.card_radius_px,
            4.0,
            20.0,
            &mut warnings,
        )?;
        self.surface.border_width_px = clamp_finite(
            "surface.border_width_px",
            self.surface.border_width_px,
            0.0,
            2.0,
            &mut warnings,
        )?;
        self.typography.base_font_size_px = clamp_finite(
            "typography.base_font_size_px",
            self.typography.base_font_size_px,
            11.0,
            18.0,
            &mut warnings,
        )?;

        Ok(ValidatedTheme {
            config: self,
            warnings,
        })
    }

    pub fn parsed_window_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(RgbaColor::parse_hex(&self.colors.window_bg)?.with_opacity(self.surface.window_opacity))
    }

    pub fn parsed_sidebar_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(RgbaColor::parse_hex(&self.colors.sidebar_bg)?
            .with_opacity(self.surface.sidebar_opacity))
    }

    pub fn parsed_card_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(RgbaColor::parse_hex(&self.colors.card_bg)?.with_opacity(self.surface.card_opacity))
    }

    pub fn parsed_card_hover_bg(&self) -> Result<RgbaColor, ThemeError> {
        Ok(RgbaColor::parse_hex(&self.colors.card_hover_bg)?
            .with_opacity(self.surface.card_opacity))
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
    fn default_themes_round_trip() {
        for preset in [
            ThemeConfig::macos_dark_default(),
            ThemeConfig::macos_light_default(),
        ] {
            let toml_text = preset.to_toml_string().expect("serialize preset");
            let parsed = ThemeConfig::from_toml_str(&toml_text).expect("parse round-trip");
            assert!(parsed.warnings.is_empty());
            assert_eq!(parsed.config, preset);
        }
    }

    #[test]
    fn clamps_out_of_range_surface_values() {
        let mut theme = ThemeConfig::macos_dark_default();
        theme.surface.window_opacity = 0.05;
        theme.surface.backdrop_blur_px = 120.0;
        theme.surface.border_width_px = 9.0;
        theme.typography.base_font_size_px = 30.0;
        let toml_text = toml::to_string_pretty(&theme).unwrap();
        let validated = ThemeConfig::from_toml_str(&toml_text).unwrap();
        assert_eq!(validated.config.surface.window_opacity, 0.55);
        assert_eq!(validated.config.surface.backdrop_blur_px, 48.0);
        assert_eq!(validated.config.surface.border_width_px, 2.0);
        assert_eq!(validated.config.typography.base_font_size_px, 18.0);
        assert_eq!(validated.warnings.len(), 4);
    }

    #[test]
    fn rejects_unknown_fields_and_bad_hex() {
        let mut bad_hex = ThemeConfig::macos_dark_default();
        bad_hex.colors.accent = "javascript:alert(1)".to_owned();
        let bad_toml = toml::to_string_pretty(&bad_hex).unwrap();
        assert!(ThemeConfig::from_toml_str(&bad_toml).is_err());

        let unknown = format!(
            "{}\n[evil]\ncmd = \"id\"\n",
            ThemeConfig::macos_dark_default().to_toml_string().unwrap()
        );
        assert!(ThemeConfig::from_toml_str(&unknown).is_err());
    }
}
