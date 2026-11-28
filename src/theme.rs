use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Default,
    Tty,
}

#[derive(Debug, Clone)]
pub struct BtopTheme {
    pub colors: HashMap<String, String>,
}

fn default_theme_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("main_bg", "#00"),
        ("main_fg", "#dcdcdc"),
        ("title", "#f5f5f5"),
        ("hi_fg", "#d45a5a"),
        ("selected_bg", "#6a2f2f"),
        ("selected_fg", "#ffffff"),
        ("inactive_fg", "#8a8a8a"),
        ("graph_text", "#8f9a90"),
        ("meter_bg", "#4a4a4a"),
        ("proc_misc", "#3fe06f"),
        ("cpu_box", "#6f8f78"),
        ("mem_box", "#8a8a62"),
        ("net_box", "#7e79b0"),
        ("proc_box", "#a86868"),
        ("div_line", "#5a5a5a"),
        ("temp_start", "#4897d4"),
        ("temp_mid", "#5474e8"),
        ("temp_end", "#ff40b6"),
        ("cpu_start", "#77ca9b"),
        ("cpu_mid", "#cbc06c"),
        ("cpu_end", "#dc4c4c"),
        ("free_start", "#384f21"),
        ("free_mid", "#b5e685"),
        ("free_end", "#dcff85"),
        ("cached_start", "#163350"),
        ("cached_mid", "#74e6fc"),
        ("cached_end", "#26c5ff"),
        ("available_start", "#4e3f0e"),
        ("available_mid", "#ffd77a"),
        ("available_end", "#ffb814"),
        ("used_start", "#592b26"),
        ("used_mid", "#d9626d"),
        ("used_end", "#ff4769"),
        ("download_start", "#291f75"),
        ("download_mid", "#4f43a3"),
        ("download_end", "#b0a9de"),
        ("upload_start", "#620665"),
        ("upload_mid", "#7d4180"),
        ("upload_end", "#dcafde"),
        ("process_start", "#80d0a3"),
        ("process_mid", "#dcd179"),
        ("process_end", "#d45454"),
    ])
}

fn tty_theme_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("main_bg", "\x1b[0;40m"),
        ("main_fg", "\x1b[37m"),
        ("title", "\x1b[97m"),
        ("hi_fg", "\x1b[91m"),
        ("selected_bg", "\x1b[41m"),
        ("selected_fg", "\x1b[97m"),
        ("inactive_fg", "\x1b[90m"),
        ("graph_text", "\x1b[37m"),
        ("meter_bg", "\x1b[90m"),
        ("proc_misc", "\x1b[92m"),
        ("cpu_box", "\x1b[32m"),
        ("mem_box", "\x1b[33m"),
        ("net_box", "\x1b[35m"),
        ("proc_box", "\x1b[31m"),
        ("div_line", "\x1b[90m"),
        ("temp_start", "\x1b[94m"),
        ("temp_mid", "\x1b[96m"),
        ("temp_end", "\x1b[95m"),
        ("cpu_start", "\x1b[92m"),
        ("cpu_mid", "\x1b[93m"),
        ("cpu_end", "\x1b[91m"),
        ("free_start", "\x1b[32m"),
        ("free_mid", ""),
        ("free_end", "\x1b[92m"),
        ("cached_start", "\x1b[36m"),
        ("cached_mid", ""),
        ("cached_end", "\x1b[96m"),
        ("available_start", "\x1b[33m"),
        ("available_mid", ""),
        ("available_end", "\x1b[93m"),
        ("used_start", "\x1b[31m"),
        ("used_mid", ""),
        ("used_end", "\x1b[91m"),
        ("download_start", "\x1b[34m"),
        ("download_mid", ""),
        ("download_end", "\x1b[94m"),
        ("upload_start", "\x1b[35m"),
        ("upload_mid", ""),
        ("upload_end", "\x1b[95m"),
        ("process_start", "\x1b[32m"),
        ("process_mid", "\x1b[33m"),
        ("process_end", "\x1b[31m"),
    ])
}

/// btop's 24-bit -> 256-color conversion
pub fn truecolor_to_256(r: i32, g: i32, b: i32) -> i32 {
    let red = (r as f64 / 11.0).round() as i32;
    let green = (g as f64 / 11.0).round() as i32;
    let blue = (b as f64 / 11.0).round() as i32;
    if red == green && red == blue {
        232 + red.clamp(0, 23)
    } else {
        let rr = (r as f64 / 51.0).round() as i32;
        let gg = (g as f64 / 51.0).round() as i32;
        let bb = (b as f64 / 51.0).round() as i32;
        rr * 36 + gg * 6 + bb + 16
    }
}

pub fn hex_to_dec(hexa: &str) -> [i32; 3] {
    let s = hexa.strip_prefix('#').unwrap_or(hexa);
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return [-1, -1, -1];
    }
    if s.len() == 2 {
        if let Ok(v) = i32::from_str_radix(s, 16) {
            return [v, v, v];
        }
    } else if s.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            i32::from_str_radix(&s[0..2], 16),
            i32::from_str_radix(&s[2..4], 16),
            i32::from_str_radix(&s[4..6], 16),
        ) {
            return [r, g, b];
        }
    }
    [-1, -1, -1]
}

pub fn dec_to_color(r: i32, g: i32, b: i32, lowcolor: bool, is_bg: bool) -> String {
    let r = r.clamp(0, 255);
    let g = g.clamp(0, 255);
    let b = b.clamp(0, 255);
    let depth = if is_bg { "48" } else { "38" };
    if lowcolor {
        format!("\x1b[{};5;{}m", depth, truecolor_to_256(r, g, b))
    } else {
        format!("\x1b[{};2;{};{};{}m", depth, r, g, b)
    }
}

pub fn hex_to_color(hexa: &str, lowcolor: bool, is_bg: bool) -> String {
    let [r, g, b] = hex_to_dec(hexa);
    if r < 0 {
        return String::new();
    }
    dec_to_color(r, g, b, lowcolor, is_bg)
}

impl BtopTheme {
    pub fn new(mode: ThemeMode, lowcolor: bool, theme_background: bool) -> Self {
        let mut colors = HashMap::new();

        match mode {
            ThemeMode::Tty => {
                let src = tty_theme_map();
                for (k, v) in &src {
                    if *k == "main_bg" && !theme_background {
                        colors.insert((*k).to_string(), "\x1b[49m".to_string());
                    } else {
                        colors.insert((*k).to_string(), (*v).to_string());
                    }
                }
            }
            ThemeMode::Default => {
                let src = default_theme_map();
                for (k, v) in &src {
                    if *k == "main_bg" && !theme_background {
                        colors.insert((*k).to_string(), "\x1b[49m".to_string());
                        continue;
                    }
                    let is_bg = k.ends_with("bg") && *k != "meter_bg";
                    colors.insert((*k).to_string(), hex_to_color(v, lowcolor, is_bg));
                }
            }
        }

        Self { colors }
    }

    pub fn c(&self, key: &str) -> &str {
        self.colors.get(key).map(|s| s.as_str()).unwrap_or("")
    }
}
