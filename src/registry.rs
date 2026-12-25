//! Built-in 14-adapter DAP default registry with workspace-bounded language and root-marker
//! auto-discovery.
//!
//! Includes canonical defaults for `codelldb`, `lldb-dap`, `gdb`, `delve`, `debugpy`, `js-debug`,
//! `netcoredbg`, `java-debug`, `ruby-debug`, `php-debug`, `go-dlv`, `bashdb`, `perl-debug`, and
//! `rdbg`, plus upstream aliases (`dlv`, `js-debug-adapter`, `php-debug-adapter`,
//! `bash-debug-adapter`).

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{error::DapError, policy::DapWorkspaceRoot};

/// Exact number of built-in default DAP adapters registered by [`DapAdapterRegistry::builtin`].
pub const BUILTIN_DAP_ADAPTER_COUNT: usize = 14;

/// Maximum number of adapters permitted in a [`DapAdapterRegistry`] instance.
pub const MAX_REGISTERED_ADAPTERS: usize = 64;

/// Maximum directory ancestor hops walked inside a workspace when checking root markers.
const MAX_ANCESTOR_WALK_DEPTH: usize = 64;

/// Maximum directory entries inspected per directory when evaluating glob root markers (e.g. `*.sln`).
const MAX_DIR_ENTRIES_PER_MARKER_SCAN: usize = 1024;

/// Native debugger preference order when selecting an adapter for an extensionless binary.
const NATIVE_EXTENSIONLESS_ORDER: &[&str] = &["codelldb", "lldb-dap", "gdb"];

/// Wire transport kind advertised by a [`BuiltinDapAdapter`] entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DapTransportKind {
    /// Communicate over adapter stdin/stdout pipes.
    #[default]
    Stdio,
    /// Communicate over localhost TCP (`127.0.0.1` by default, e.g. `js-debug`, `codelldb`).
    Tcp,
    /// Communicate over a Unix domain socket (`#[cfg(unix)]`, e.g. `delve`).
    UnixSocket,
}

impl DapTransportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Tcp => "tcp",
            Self::UnixSocket => "unix_socket",
        }
    }
}

/// Metadata describing a DAP debug adapter in [`DapAdapterRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinDapAdapter {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub transport: DapTransportKind,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub file_types: Vec<String>,
    #[serde(default)]
    pub root_markers: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub accepts_directory_program: bool,
}

impl BuiltinDapAdapter {
    /// Returns `true` if `candidate` matches this adapter's canonical name or any alias
    /// (case-insensitive).
    pub fn matches_name(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        self.name.eq_ignore_ascii_case(trimmed)
            || self
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(trimmed))
    }

    /// Returns `true` if this adapter supports `language` (case-insensitive).
    pub fn supports_language(&self, language: &str) -> bool {
        let trimmed = language.trim();
        self.languages
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(trimmed))
    }

    /// Returns `true` if this adapter handles the file extension of `program_path` (e.g. `.rs`).
    pub fn matches_file_extension(&self, program_path: &Path) -> bool {
        let Some(ext) = program_path.extension().and_then(|value| value.to_str()) else {
            return false;
        };
        let dotted = format!(".{}", ext.to_ascii_lowercase());
        self.file_types
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&dotted))
    }
}

/// Ranked auto-discovery match produced by [`DapAdapterRegistry::discover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterDiscoveryMatch {
    pub adapter: BuiltinDapAdapter,
    pub matched_extension: bool,
    pub matched_language: bool,
    pub matched_root_markers: Vec<String>,
    pub matched_root_dir: Option<PathBuf>,
    pub score: u32,
}

/// Registry of built-in and custom DAP adapter specifications supporting name/alias lookup,
/// language matching, file extension matching, and workspace-bounded root-marker auto-discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DapAdapterRegistry {
    adapters: Vec<BuiltinDapAdapter>,
}

impl Default for DapAdapterRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl DapAdapterRegistry {
    /// Construct the built-in 14-adapter default registry:
    /// `codelldb`, `lldb-dap`, `gdb`, `delve`, `debugpy`, `js-debug`, `netcoredbg`,
    /// `java-debug`, `ruby-debug`, `php-debug`, `go-dlv`, `bashdb`, `perl-debug`, `rdbg`.
    pub fn builtin() -> Self {
        Self {
            adapters: builtin_dap_adapters(),
        }
    }

    /// All registered adapters in deterministic registry order.
    pub fn adapters(&self) -> &[BuiltinDapAdapter] {
        &self.adapters
    }

    /// Number of registered adapters.
    pub const fn len(&self) -> usize {
        self.adapters.len()
    }

    /// Returns `true` if no adapters are registered.
    pub const fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Look up an adapter by canonical name or alias (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&BuiltinDapAdapter> {
        self.adapters
            .iter()
            .find(|adapter| adapter.matches_name(name))
    }

    /// Register or replace an adapter specification by canonical name, bounded by
    /// [`MAX_REGISTERED_ADAPTERS`].
    pub fn register(&mut self, adapter: BuiltinDapAdapter) -> Result<(), DapError> {
        let name = adapter.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(DapError::InvalidArgument(
                "adapter name must be 1..=64 bytes".to_owned(),
            ));
        }
        if adapter.command.trim().is_empty() {
            return Err(DapError::InvalidArgument(format!(
                "adapter `{name}` must specify a non-empty command"
            )));
        }
        for marker in &adapter.root_markers {
            if !is_valid_root_marker(marker) {
                return Err(DapError::InvalidArgument(format!(
                    "adapter `{name}` contains invalid root marker `{marker}` (must be a single filename component or `*.ext` glob)"
                )));
            }
        }
        if let Some(existing) = self
            .adapters
            .iter_mut()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
        {
            *existing = adapter;
            return Ok(());
        }
        if self.adapters.len() >= MAX_REGISTERED_ADAPTERS {
            return Err(DapError::InvalidArgument(format!(
                "DAP adapter registry limit ({MAX_REGISTERED_ADAPTERS}) exceeded"
            )));
        }
        self.adapters.push(adapter);
        Ok(())
    }

    /// Return all adapters supporting `language` (case-insensitive).
    pub fn for_language(&self, language: &str) -> Vec<&BuiltinDapAdapter> {
        let normalized = normalize_language_alias(language);
        self.adapters
            .iter()
            .filter(|adapter| {
                adapter.supports_language(language) || adapter.supports_language(normalized)
            })
            .collect()
    }

    /// Return all adapters matching the extension of `program_path`.
    pub fn for_file_path(&self, program_path: impl AsRef<Path>) -> Vec<&BuiltinDapAdapter> {
        let path = program_path.as_ref();
        self.adapters
            .iter()
            .filter(|adapter| adapter.matches_file_extension(path))
            .collect()
    }

    /// Auto-discover and rank adapters for `workspace_root` given an optional workspace-contained
    /// `program` path and optional explicit `language` hint.
    ///
    /// Uses [`DapWorkspaceRoot`] (backed by `oms_platform_fs_safe::WorkspaceBoundary`) to fail
    /// closed on invalid roots, `..` traversal, outside-workspace paths, or escaping symlinks.
    /// Root-marker traversal never escapes `workspace_root`.
    pub fn discover(
        &self,
        workspace_root: &Path,
        program: Option<&Path>,
        language: Option<&str>,
    ) -> Vec<AdapterDiscoveryMatch> {
        let Ok(workspace) = DapWorkspaceRoot::new(workspace_root) else {
            return Vec::new();
        };
        // Verify the workspace root itself is resolvable (rejects symlink loops / unreadable roots).
        if workspace.resolve_contained(".").is_err() {
            return Vec::new();
        }
        let contained_program = match program {
            Some(prog) => {
                let Some(raw) = prog.to_str() else {
                    return Vec::new();
                };
                let Ok(contained) = workspace.resolve_contained(raw) else {
                    return Vec::new();
                };
                Some(contained)
            }
            None => None,
        };

        let resolved_program = contained_program
            .as_ref()
            .map(|item| item.absolute.as_path());
        let program_is_dir = resolved_program.is_some_and(Path::is_dir);
        let program_has_ext = resolved_program.and_then(Path::extension).is_some();

        let search_rel = match contained_program.as_ref() {
            Some(contained) if program_is_dir => contained.relative.as_path(),
            Some(contained) => contained.relative.parent().unwrap_or_else(|| Path::new("")),
            None => Path::new(""),
        };
        let canonical_root = workspace.canonical_root();

        let normalized_lang = language.map(normalize_language_alias);

        let mut ranked: Vec<(usize, AdapterDiscoveryMatch)> = Vec::new();
        for (registry_idx, adapter) in self.adapters.iter().enumerate() {
            let matched_extension =
                resolved_program.is_some_and(|prog| adapter.matches_file_extension(prog));
            let matched_language = language.is_some_and(|lang| adapter.supports_language(lang))
                || normalized_lang.is_some_and(|lang| adapter.supports_language(lang));
            let (matched_root_dir, matched_root_markers) = find_root_markers_bounded(
                search_rel,
                canonical_root.as_deref(),
                &adapter.root_markers,
            );

            let is_native_fallback = resolved_program.is_some()
                && !program_has_ext
                && !program_is_dir
                && NATIVE_EXTENSIONLESS_ORDER
                    .iter()
                    .any(|candidate| adapter.name.eq_ignore_ascii_case(candidate));

            if !matched_extension
                && !matched_language
                && matched_root_markers.is_empty()
                && !is_native_fallback
            {
                continue;
            }

            let mut score: u32 = 0;
            if matched_language {
                score = score.saturating_add(120);
            }
            if matched_extension {
                score = score.saturating_add(100);
            }
            if !matched_root_markers.is_empty() {
                let marker_bonus = u32::try_from(matched_root_markers.len())
                    .unwrap_or(u32::MAX)
                    .min(4)
                    .saturating_mul(10);
                score = score.saturating_add(40).saturating_add(marker_bonus);
            }
            if program_is_dir && adapter.accepts_directory_program {
                score = score.saturating_add(30);
            }
            if is_native_fallback {
                let native_rank = NATIVE_EXTENSIONLESS_ORDER
                    .iter()
                    .position(|candidate| adapter.name.eq_ignore_ascii_case(candidate))
                    .unwrap_or(NATIVE_EXTENSIONLESS_ORDER.len());
                let native_bonus =
                    u32::try_from(NATIVE_EXTENSIONLESS_ORDER.len().saturating_sub(native_rank))
                        .unwrap_or(0)
                        .saturating_mul(5);
                score = score.saturating_add(10).saturating_add(native_bonus);
            }

            ranked.push((
                registry_idx,
                AdapterDiscoveryMatch {
                    adapter: adapter.clone(),
                    matched_extension,
                    matched_language,
                    matched_root_markers,
                    matched_root_dir,
                    score,
                },
            ));
        }

        ranked.sort_by(|(left_idx, left), (right_idx, right)| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left_idx.cmp(right_idx))
        });

        ranked.into_iter().map(|(_, entry)| entry).collect()
    }

    /// Select the single highest-ranked adapter match for `workspace_root`.
    pub fn select_best(
        &self,
        workspace_root: &Path,
        program: Option<&Path>,
        language: Option<&str>,
    ) -> Option<AdapterDiscoveryMatch> {
        self.discover(workspace_root, program, language)
            .into_iter()
            .next()
    }
}

/// Return all 14 built-in default DAP adapters in canonical order.
pub fn builtin_dap_adapters() -> Vec<BuiltinDapAdapter> {
    let entries = vec![
        BuiltinDapAdapter {
            name: "codelldb".to_owned(),
            command: "codelldb".to_owned(),
            args: strings(&["--port", "${port}"]),
            transport: DapTransportKind::Tcp,
            languages: strings(&["c", "cpp", "rust", "zig"]),
            file_types: strings(&[
                ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".rs", ".zig",
            ]),
            root_markers: strings(&[
                "Cargo.toml",
                "CMakeLists.txt",
                "Makefile",
                "compile_commands.json",
                "build.zig",
            ]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "lldb-dap".to_owned(),
            command: "lldb-dap".to_owned(),
            args: Vec::new(),
            transport: DapTransportKind::Stdio,
            languages: strings(&["c", "cpp", "objc", "swift", "rust", "zig"]),
            file_types: strings(&[
                ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".swift", ".rs", ".zig",
            ]),
            root_markers: strings(&[
                "Package.swift",
                "Cargo.toml",
                "Makefile",
                "CMakeLists.txt",
                "build.zig",
            ]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "gdb".to_owned(),
            command: "gdb".to_owned(),
            args: strings(&["-i", "dap"]),
            transport: DapTransportKind::Stdio,
            languages: strings(&["c", "cpp", "rust"]),
            file_types: strings(&[
                ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".rs",
            ]),
            root_markers: strings(&[
                "Makefile",
                "CMakeLists.txt",
                "Cargo.toml",
                "compile_commands.json",
            ]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "delve".to_owned(),
            command: "dlv".to_owned(),
            args: strings(&["dap"]),
            transport: DapTransportKind::UnixSocket,
            languages: strings(&["go"]),
            file_types: strings(&[".go"]),
            root_markers: strings(&["go.mod", "go.sum", "go.work"]),
            aliases: strings(&["dlv"]),
            accepts_directory_program: true,
        },
        BuiltinDapAdapter {
            name: "debugpy".to_owned(),
            command: "python".to_owned(),
            args: strings(&["-m", "debugpy.adapter"]),
            transport: DapTransportKind::Stdio,
            languages: strings(&["python"]),
            file_types: strings(&[".py"]),
            root_markers: strings(&["pyproject.toml", "setup.py", "requirements.txt", "Pipfile"]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "js-debug".to_owned(),
            command: "js-debug-adapter".to_owned(),
            args: strings(&["${port}", "127.0.0.1"]),
            transport: DapTransportKind::Tcp,
            languages: strings(&["javascript", "typescript"]),
            file_types: strings(&[".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"]),
            root_markers: strings(&["package.json", "tsconfig.json", "jsconfig.json"]),
            aliases: strings(&["js-debug-adapter"]),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "netcoredbg".to_owned(),
            command: "netcoredbg".to_owned(),
            args: strings(&["--interpreter=vscode"]),
            transport: DapTransportKind::Stdio,
            languages: strings(&["csharp", "fsharp"]),
            file_types: strings(&[".cs", ".csx", ".fs", ".fsx"]),
            root_markers: strings(&["*.sln", "*.csproj", "*.fsproj", "global.json"]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "java-debug".to_owned(),
            command: "java-debug-adapter".to_owned(),
            args: Vec::new(),
            transport: DapTransportKind::Stdio,
            languages: strings(&["java"]),
            file_types: strings(&[".java"]),
            root_markers: strings(&[
                "pom.xml",
                "build.gradle",
                "build.gradle.kts",
                "settings.gradle",
                "settings.gradle.kts",
            ]),
            aliases: strings(&["java-debug-adapter"]),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "ruby-debug".to_owned(),
            command: "rdbg".to_owned(),
            args: strings(&["--open", "--command", "--"]),
            transport: DapTransportKind::Stdio,
            languages: strings(&["ruby"]),
            file_types: strings(&[".rb", ".rake", ".gemspec"]),
            root_markers: strings(&["Gemfile", "Rakefile", ".ruby-version"]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "php-debug".to_owned(),
            command: "php-debug-adapter".to_owned(),
            args: Vec::new(),
            transport: DapTransportKind::Stdio,
            languages: strings(&["php"]),
            file_types: strings(&[".php", ".phtml"]),
            root_markers: strings(&["composer.json", "composer.lock"]),
            aliases: strings(&["php-debug-adapter"]),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "go-dlv".to_owned(),
            command: "dlv".to_owned(),
            args: strings(&["dap", "--listen=127.0.0.1:${port}"]),
            transport: DapTransportKind::Tcp,
            languages: strings(&["go"]),
            file_types: strings(&[".go"]),
            root_markers: strings(&["go.mod", "go.sum", "go.work"]),
            aliases: Vec::new(),
            accepts_directory_program: true,
        },
        BuiltinDapAdapter {
            name: "bashdb".to_owned(),
            command: "bash-debug-adapter".to_owned(),
            args: Vec::new(),
            transport: DapTransportKind::Stdio,
            languages: strings(&["bash", "shell", "shellscript"]),
            file_types: strings(&[".sh", ".bash"]),
            root_markers: strings(&[".bashrc", ".bash_profile"]),
            aliases: strings(&["bash-debug-adapter"]),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "perl-debug".to_owned(),
            command: "perl-debug-adapter".to_owned(),
            args: Vec::new(),
            transport: DapTransportKind::Stdio,
            languages: strings(&["perl"]),
            file_types: strings(&[".pl", ".pm", ".t"]),
            root_markers: strings(&["cpanfile", "Makefile.PL", "Build.PL"]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
        BuiltinDapAdapter {
            name: "rdbg".to_owned(),
            command: "rdbg".to_owned(),
            args: strings(&["--open", "--command", "--"]),
            transport: DapTransportKind::Stdio,
            languages: strings(&["ruby"]),
            file_types: strings(&[".rb", ".rake", ".gemspec"]),
            root_markers: strings(&["Gemfile", "Rakefile", ".ruby-version"]),
            aliases: Vec::new(),
            accepts_directory_program: false,
        },
    ];
    debug_assert_eq!(entries.len(), BUILTIN_DAP_ADAPTER_COUNT);
    debug_assert!(entries.iter().all(|entry| {
        entry
            .root_markers
            .iter()
            .all(|marker| is_valid_root_marker(marker))
    }));
    entries
}

/// Validate that a root marker is either a single plain filename component (no path separators,
/// traversal, drive prefixes, wildcards, or control characters) or a single `*.ext` suffix glob.
fn is_valid_root_marker(marker: &str) -> bool {
    if marker.is_empty() || marker.len() > 255 {
        return false;
    }
    if marker
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':'))
    {
        return false;
    }
    if let Some(ext) = marker.strip_prefix("*.") {
        return !ext.is_empty()
            && !ext.starts_with('.')
            && !ext.ends_with('.')
            && !ext.contains('*')
            && !ext.contains("..");
    }
    if marker.contains('*') || marker == "." || marker == ".." {
        return false;
    }
    let mut components = Path::new(marker).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn normalize_language_alias(language: &str) -> &str {
    match language.trim().to_ascii_lowercase().as_str() {
        "c++" => "cpp",
        "c#" | "cs" => "csharp",
        "f#" | "fs" => "fsharp",
        "py" => "python",
        "js" => "javascript",
        "ts" => "typescript",
        "rb" => "ruby",
        "rs" => "rust",
        "sh" => "bash",
        "pl" => "perl",
        "golang" => "go",
        _ => language.trim(),
    }
}

/// Walk upward across verified workspace-relative ancestors from `search_rel` to `canonical_root`
/// (inclusive, bounded) and return the closest existing directory matching one or more `markers`.
///
/// Because `search_rel` is produced by [`DapWorkspaceRoot::resolve_contained`], it contains only
/// normalized relative path components with symlink-verified ancestors, so joining onto
/// `canonical_root` can never escape the workspace.
fn find_root_markers_bounded(
    search_rel: &Path,
    canonical_root: Option<&Path>,
    markers: &[String],
) -> (Option<PathBuf>, Vec<String>) {
    let Some(root) = canonical_root else {
        return (None, Vec::new());
    };
    if markers.is_empty() {
        return (None, Vec::new());
    }
    for rel_dir in search_rel.ancestors().take(MAX_ANCESTOR_WALK_DEPTH) {
        let current = if rel_dir.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel_dir)
        };
        let is_real_dir = std::fs::symlink_metadata(&current)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
        if !is_real_dir {
            continue;
        }
        let matched = matched_markers_in_dir(&current, markers);
        if !matched.is_empty() {
            return (Some(current), matched);
        }
    }
    (None, Vec::new())
}

fn matched_markers_in_dir(dir: &Path, markers: &[String]) -> Vec<String> {
    let mut matched = Vec::new();
    let mut glob_suffixes: Vec<(&str, &str)> = Vec::new();

    for marker in markers {
        if !is_valid_root_marker(marker) {
            continue;
        }
        if let Some(suffix) = marker.strip_prefix('*') {
            glob_suffixes.push((marker.as_str(), suffix));
        } else if std::fs::symlink_metadata(dir.join(marker))
            .is_ok_and(|meta| !meta.file_type().is_symlink())
        {
            matched.push(marker.clone());
        }
    }

    if !glob_suffixes.is_empty() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.take(MAX_DIR_ENTRIES_PER_MARKER_SCAN).flatten() {
                if !entry.file_type().is_ok_and(|ft| !ft.is_symlink()) {
                    continue;
                }
                let file_name = entry.file_name();
                let name_text = file_name.to_string_lossy();
                for &(marker_pattern, suffix) in &glob_suffixes {
                    if name_text.len() > suffix.len()
                        && name_text.ends_with(suffix)
                        && !matched.iter().any(|existing| existing == marker_pattern)
                    {
                        matched.push(marker_pattern.to_owned());
                    }
                }
            }
        }
    }

    matched
}
