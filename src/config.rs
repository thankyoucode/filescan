use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageRule {
    pub stack: String,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub path_hints: Vec<String>,
    #[serde(default)]
    pub content_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub ignore_dirs: Vec<String>,
    pub project_markers: Vec<String>,
    pub languages: Vec<LanguageRule>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ignore_dirs: vec![
                ".cache",
                ".tmp",
                "tmp",
                "temp",
                "__pycache__",
                ".pytest_cache",
                ".ruff_cache",
                "node_modules",
                "target",
                "dist",
                "build",
                ".svelte-kit",
                ".next",
                ".nuxt",
                ".output",
                ".angular",
                ".gradle",
                ".m2",
                ".venv",
                "venv",
                "env",
                ".git",
                ".npm",
                ".pnpm-store",
                ".yarn",
                ".cargo",
                ".rustup",
                ".vercel",
                "snap",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            project_markers: vec![
                "package.json",
                "Cargo.toml",
                "pom.xml",
                "build.gradle",
                "build.gradle.kts",
                "CMakeLists.txt",
                "Makefile",
                "go.mod",
                "pyproject.toml",
                ".obsidian",
                ".git",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            languages: vec![
                LanguageRule {
                    stack: "sveltekit".into(),
                    extensions: vec!["svelte".into()],
                    path_hints: vec!["svelte".into()],
                    content_hints: vec!["@sveltejs/kit".into()],
                },
                LanguageRule {
                    stack: "nextjs".into(),
                    extensions: vec![],
                    path_hints: vec!["next".into()],
                    content_hints: vec!["next/".into(), "from 'next'".into(), "from \"next\"".into()],
                },
                LanguageRule {
                    stack: "nuxt".into(),
                    extensions: vec![],
                    path_hints: vec!["nuxt".into()],
                    content_hints: vec!["#import".into(), "nuxt/app".into()],
                },
                LanguageRule {
                    stack: "angular".into(),
                    extensions: vec![],
                    path_hints: vec!["angular".into()],
                    content_hints: vec!["@angular/".into()],
                },
                LanguageRule {
                    stack: "astro".into(),
                    extensions: vec!["astro".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "tanstack".into(),
                    extensions: vec![],
                    path_hints: vec!["tanstack".into(), "route".into()],
                    content_hints: vec!["@tanstack/".into()],
                },
                LanguageRule {
                    stack: "react".into(),
                    extensions: vec!["jsx".into(), "tsx".into()],
                    path_hints: vec![],
                    content_hints: vec!["from 'react'".into(), "from \"react\"".into(), "from 'react-dom'".into()],
                },
                LanguageRule {
                    stack: "vue".into(),
                    extensions: vec!["vue".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "solid".into(),
                    extensions: vec![],
                    path_hints: vec![],
                    content_hints: vec!["solid-js".into()],
                },
                LanguageRule {
                    stack: "flutter".into(),
                    extensions: vec![],
                    path_hints: vec!["flutter".into()],
                    content_hints: vec!["package:flutter".into()],
                },
                LanguageRule {
                    stack: "deno".into(),
                    extensions: vec![],
                    path_hints: vec!["deno".into()],
                    content_hints: vec!["deno.land".into()],
                },
                LanguageRule {
                    stack: "node".into(),
                    extensions: vec!["js".into(), "mjs".into(), "cjs".into(), "ts".into(), "mts".into(), "cts".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "rust".into(),
                    extensions: vec!["rs".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "python".into(),
                    extensions: vec!["py".into(), "pyi".into(), "pyx".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "go".into(),
                    extensions: vec!["go".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "c".into(),
                    extensions: vec!["c".into(), "h".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "cpp".into(),
                    extensions: vec![
                        "cpp".into(), "cc".into(), "cxx".into(), "c++".into(), "hpp".into(),
                        "hh".into(), "hxx".into(), "ipp".into(), "inl".into(), "tpp".into(),
                    ],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "csharp".into(),
                    extensions: vec!["cs".into(), "csx".into(), "razor".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "java".into(),
                    extensions: vec!["java".into(), "gradle".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "kotlin".into(),
                    extensions: vec!["kt".into(), "kts".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "scala".into(),
                    extensions: vec!["scala".into(), "sc".into(), "sbt".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "groovy".into(),
                    extensions: vec!["groovy".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "swift".into(),
                    extensions: vec!["swift".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "objectivec".into(),
                    extensions: vec!["m".into(), "mm".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "ruby".into(),
                    extensions: vec!["rb".into(), "erb".into(), "rake".into(), "gemspec".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "php".into(),
                    extensions: vec!["php".into(), "phtml".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "perl".into(),
                    extensions: vec!["pl".into(), "pm".into(), "t".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "lua".into(),
                    extensions: vec!["lua".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "r".into(),
                    extensions: vec!["r".into(), "rmd".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "julia".into(),
                    extensions: vec!["jl".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "haskell".into(),
                    extensions: vec!["hs".into(), "lhs".into(), "cabal".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "elixir".into(),
                    extensions: vec!["ex".into(), "exs".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "erlang".into(),
                    extensions: vec!["erl".into(), "hrl".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "clojure".into(),
                    extensions: vec!["clj".into(), "cljs".into(), "cljc".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "dart".into(),
                    extensions: vec!["dart".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "zig".into(),
                    extensions: vec!["zig".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "nim".into(),
                    extensions: vec!["nim".into(), "nims".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "crystal".into(),
                    extensions: vec!["cr".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "ocaml".into(),
                    extensions: vec!["ml".into(), "mli".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "fsharp".into(),
                    extensions: vec!["fs".into(), "fsx".into(), "fsi".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "fortran".into(),
                    extensions: vec!["f".into(), "f90".into(), "f95".into(), "f03".into(), "f08".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "assembly".into(),
                    extensions: vec!["asm".into(), "s".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "shell".into(),
                    extensions: vec!["sh".into(), "bash".into(), "zsh".into(), "fish".into(), "ksh".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "powershell".into(),
                    extensions: vec!["ps1".into(), "psm1".into(), "psd1".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "batch".into(),
                    extensions: vec!["bat".into(), "cmd".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "sql".into(),
                    extensions: vec!["sql".into(), "psql".into(), "plsql".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "web".into(),
                    extensions: vec![
                        "html".into(), "htm".into(), "css".into(), "scss".into(), "sass".into(),
                        "less".into(), "styl".into(),
                    ],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "config".into(),
                    extensions: vec![
                        "json".into(), "jsonc".into(), "json5".into(), "yaml".into(), "yml".into(),
                        "toml".into(), "ini".into(), "cfg".into(), "conf".into(), "xml".into(),
                        "env".into(),
                    ],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "terraform".into(),
                    extensions: vec!["tf".into(), "tfvars".into(), "hcl".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "nix".into(),
                    extensions: vec!["nix".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "protobuf".into(),
                    extensions: vec!["proto".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "graphql".into(),
                    extensions: vec!["graphql".into(), "gql".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "solidity".into(),
                    extensions: vec!["sol".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "verilog".into(),
                    extensions: vec!["v".into(), "sv".into(), "vhd".into(), "vhdl".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "matlab".into(),
                    extensions: vec!["mlx".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "latex".into(),
                    extensions: vec!["tex".into(), "sty".into(), "bib".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "elm".into(),
                    extensions: vec!["elm".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "purescript".into(),
                    extensions: vec!["purs".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "rescript".into(),
                    extensions: vec!["res".into(), "resi".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "gleam".into(),
                    extensions: vec!["gleam".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "pascal".into(),
                    extensions: vec!["pas".into(), "pp".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "lisp".into(),
                    extensions: vec!["lisp".into(), "el".into(), "scm".into(), "ss".into(), "rkt".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "prolog".into(),
                    extensions: vec!["pro".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
                LanguageRule {
                    stack: "markdown".into(),
                    extensions: vec!["md".into(), "markdown".into(), "mdx".into()],
                    path_hints: vec![],
                    content_hints: vec![],
                },
            ],
        }
    }
}

impl ScanConfig {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            let raw = fs::read_to_string(path)?;
            let parsed: Self = serde_json::from_str(&raw)?;
            Ok(parsed)
        } else {
            Ok(Self::default())
        }
    }

    pub fn ignore_set(&self) -> HashSet<String> {
        self.ignore_dirs.iter().cloned().collect()
    }

    pub fn code_extensions_set(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        for rule in &self.languages {
            for ext in &rule.extensions {
                set.insert(ext.to_lowercase());
            }
        }
        set.extend(
            ["js", "mjs", "cjs", "ts", "jsx", "tsx"]
                .iter()
                .map(|s| s.to_string()),
        );
        set
    }

    fn has_project_marker(&self, dir: &Path) -> bool {
        self.project_markers
            .iter()
            .any(|marker| dir.join(marker).exists())
    }

    pub fn detect_project_root(&self, file_path: &Path, scan_root: &Path) -> String {
        let mut cur = file_path.parent();
        while let Some(dir) = cur {
            if dir == scan_root || !dir.starts_with(scan_root) {
                break;
            }
            if self.has_project_marker(dir) {
                if let Some(name) = dir.file_name() {
                    return name.to_string_lossy().to_string();
                }
            }
            cur = dir.parent();
        }

        if self.has_project_marker(scan_root) {
            if let Some(name) = scan_root.file_name() {
                return name.to_string_lossy().to_string();
            }
        }

        if let Ok(rel) = file_path.strip_prefix(scan_root) {
            let mut comps = rel.components();
            if let Some(first) = comps.next() {
                if comps.next().is_none() {
                    return scan_root
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "workspace".to_string());
                }
                let first_name = first.as_os_str().to_string_lossy().to_string();
                if !first_name.is_empty() {
                    return first_name;
                }
            }
        }

        file_path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "workspace".to_string())
    }

    pub fn detect_dev_stack(
        &self,
        path: &Path,
        name_lower: &str,
        ext: &str,
        text_sample: Option<&str>,
    ) -> Option<String> {
        let sample = text_sample.unwrap_or("").to_lowercase();

        // Manifest files reveal the framework used by the whole project.
        if name_lower == "package.json" {
            let hints: [(&str, &str); 10] = [
                ("@sveltejs/kit", "sveltekit"),
                ("\"next\"", "nextjs"),
                ("\"nuxt\"", "nuxt"),
                ("@angular/", "angular"),
                ("\"astro\"", "astro"),
                ("@tanstack/", "tanstack"),
                ("\"vue\"", "vue"),
                ("\"solid-js\"", "solid"),
                ("\"react\"", "react"),
                ("\"express\"", "node"),
            ];
            for (needle, stack) in hints {
                if sample.contains(needle) {
                    return Some(stack.to_string());
                }
            }
            return Some("node".to_string());
        }
        if name_lower == "tsconfig.json" {
            return Some("node".to_string());
        }
        if name_lower == "deno.json" || name_lower == "deno.jsonc" {
            return Some("deno".to_string());
        }
        if name_lower == "pyproject.toml"
            || name_lower == "requirements.txt"
            || name_lower == "setup.py"
            || name_lower == "pipfile"
        {
            for (needle, stack) in [
                ("django", "django"),
                ("fastapi", "fastapi"),
                ("flask", "flask"),
            ] {
                if sample.contains(needle) {
                    return Some(stack.to_string());
                }
            }
            return Some("python".to_string());
        }
        let special = match name_lower {
            "dockerfile" | "containerfile" => Some("docker"),
            "makefile" | "gnumakefile" => Some("make"),
            "cmakelists.txt" => Some("cmake"),
            "cargo.toml" => Some("rust"),
            "go.mod" | "go.sum" | "go.work" => Some("go"),
            "gemfile" | "rakefile" => Some("ruby"),
            "composer.json" => Some("php"),
            "build.gradle" | "build.gradle.kts" => Some("gradle"),
            "pom.xml" => Some("maven"),
            _ => None,
        };
        if let Some(stack) = special {
            return Some(stack.to_string());
        }

        let path_lower = path.to_string_lossy().to_lowercase();

        for rule in &self.languages {
            let ext_match = rule.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext));
            let path_match = rule
                .path_hints
                .iter()
                .any(|h| !h.is_empty() && path_lower.contains(&h.to_lowercase()));
            let content_match = rule
                .content_hints
                .iter()
                .any(|h| !h.is_empty() && sample.contains(&h.to_lowercase()));

            // Framework rules require explicit path/content/ext match; generic rules match ext or package.json
            if !rule.path_hints.is_empty() || !rule.content_hints.is_empty() {
                if path_match
                    || content_match
                    || (ext_match && rule.extensions.len() == 1 && rule.stack == "sveltekit")
                {
                    return Some(rule.stack.clone());
                }
            } else if ext_match || (rule.stack == "node" && name_lower == "package.json") {
                return Some(rule.stack.clone());
            }
        }

        None
    }
}
