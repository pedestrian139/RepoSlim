//! Structured experiment reporting (`report.json`, `report.md`, and concise console summary table).

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::trace;
use crate::vhdx::assert_in_sandbox;
use crate::win32::{Win32Error, WindowsVersionInfo};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubCaseResult {
    pub experiment: String,
    pub case_id: String,
    pub status: String, // "PASS" | "FAIL" | "EXPECTED_ERR" | "SKIPPED" | "INFO"
    pub win32_error: Option<String>,
    pub summary: String,
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LabReport {
    pub run_id: String,
    pub run_dir: String,
    pub windows_version: WindowsVersionInfo,
    pub results: Vec<SubCaseResult>,
}

impl LabReport {
    pub fn new(run_id: String, run_dir: String, windows_version: WindowsVersionInfo) -> Self {
        Self {
            run_id,
            run_dir,
            windows_version,
            results: Vec::new(),
        }
    }

    pub fn push(&mut self, item: SubCaseResult) {
        let tag = format!("{}/{}", item.experiment, item.case_id);
        let status = item.status.clone();
        self.results.push(item);
        // Immediately flush report.md & report.json after every sub-experiment completion
        let dir = PathBuf::from(&self.run_dir);
        if let Err(e) = self.write_to_run_dir(&dir) {
            eprintln!("[report] WARNING: incremental flush after {tag} failed: {e}");
        } else {
            trace::log(&format!("REPORT_FLUSHED case={tag} status={status}"));
        }
    }

    pub fn has_failures(&self) -> bool {
        self.results.iter().any(|r| r.status == "FAIL")
    }

    pub fn render_console_table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# RepoSlim diskops-lab 实测汇总 (`{}`)", self.run_id);
        let _ = writeln!(out, "- OS: `{}`", self.windows_version.display);
        let _ = writeln!(out, "- Sandbox: `{}`", self.run_dir);
        let _ = writeln!(out);
        let _ = writeln!(out, "| Exp | Case | Status | Win32 Error | Key Finding |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
        for r in &self.results {
            let err_col = r.win32_error.as_deref().unwrap_or("-");
            let summary_clean = r.summary.replace('|', "/").replace(['\r', '\n'], " ");
            let _ = writeln!(
                out,
                "| {} | {} | **{}** | `{}` | {} |",
                r.experiment, r.case_id, r.status, err_col, summary_clean
            );
        }
        out
    }

    pub fn render_full_markdown(&self) -> String {
        let mut out = self.render_console_table();
        let _ = writeln!(out, "\n---\n\n## Detailed Structured Evidence\n");
        for r in &self.results {
            let _ = writeln!(out, "### {} / {} — `{}`\n", r.experiment, r.case_id, r.status);
            if let Some(ref e) = r.win32_error {
                let _ = writeln!(out, "- **Win32 Error**: `{e}`");
            }
            let _ = writeln!(out, "- **Summary**: {}\n", r.summary);
            let pretty = serde_json::to_string_pretty(&r.details).unwrap_or_default();
            let _ = writeln!(out, "```json\n{pretty}\n```\n");
        }
        out
    }

    pub fn write_to_run_dir(&self, run_dir: &Path) -> Result<(String, String), Win32Error> {
        let md_path = run_dir.join("report.md");
        let json_path = run_dir.join("report.json");
        assert_in_sandbox(&md_path);
        assert_in_sandbox(&json_path);

        let md = self.render_full_markdown();
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| Win32Error::custom("serialize(LabReport)", e.to_string()))?;

        let mut f_md = File::create(&md_path)
            .map_err(|e| Win32Error::custom("create(report.md)", e.to_string()))?;
        f_md.write_all(md.as_bytes())
            .map_err(|e| Win32Error::custom("write(report.md)", e.to_string()))?;
        f_md.flush()
            .map_err(|e| Win32Error::custom("flush(report.md)", e.to_string()))?;
        f_md.sync_all()
            .map_err(|e| Win32Error::custom("sync_all(report.md)", e.to_string()))?;

        let mut f_json = File::create(&json_path)
            .map_err(|e| Win32Error::custom("create(report.json)", e.to_string()))?;
        f_json
            .write_all(json.as_bytes())
            .map_err(|e| Win32Error::custom("write(report.json)", e.to_string()))?;
        f_json
            .flush()
            .map_err(|e| Win32Error::custom("flush(report.json)", e.to_string()))?;
        f_json
            .sync_all()
            .map_err(|e| Win32Error::custom("sync_all(report.json)", e.to_string()))?;

        Ok((
            md_path.to_string_lossy().into_owned(),
            json_path.to_string_lossy().into_owned(),
        ))
    }
}
