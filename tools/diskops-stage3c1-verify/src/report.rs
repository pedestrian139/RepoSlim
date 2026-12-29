//! Incremental crash-safe report writer (`report.md` & `report.json`) for Stage 3C-1.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::trace;
use crate::vhdx::assert_in_sandbox;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseResult {
    pub case_id: String,
    pub title: String,
    pub status: String, // "PASS" | "FAIL" | "SKIPPED"
    pub elapsed_ms: u64,
    pub summary: String,
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyReport {
    pub run_id: String,
    pub run_dir: String,
    pub helper_path: String,
    pub results: Vec<CaseResult>,
}

impl VerifyReport {
    pub fn new(run_id: String, run_dir: String, helper_path: String) -> Self {
        Self {
            run_id,
            run_dir,
            helper_path,
            results: Vec::new(),
        }
    }

    pub fn push(&mut self, item: CaseResult) {
        let id = item.case_id.clone();
        let status = item.status.clone();
        self.results.push(item);
        let dir = PathBuf::from(&self.run_dir);
        if let Err(e) = self.write_to_run_dir(&dir) {
            eprintln!("[report] WARNING: incremental flush after {id} failed: {e}");
        } else {
            trace::log(&format!("REPORT_FLUSHED case={id} status={status}"));
        }
    }

    pub fn has_failures(&self) -> bool {
        self.results.iter().any(|r| r.status == "FAIL")
    }

    pub fn render_console_table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# RepoSlim Stage 3C-1 VHDX 实机验收报告 (`{}`)", self.run_id);
        let _ = writeln!(out, "- Helper: `{}`", self.helper_path);
        let _ = writeln!(out, "- Sandbox: `{}`", self.run_dir);
        let _ = writeln!(out);
        let _ = writeln!(out, "| Case | Title | Status | Time (ms) | Summary |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
        for r in &self.results {
            let summary = r.summary.replace('|', "/").replace(['\r', '\n'], " ");
            let _ = writeln!(
                out,
                "| {} | {} | **{}** | {} | {} |",
                r.case_id, r.title, r.status, r.elapsed_ms, summary
            );
        }
        out
    }

    pub fn render_full_markdown(&self) -> String {
        let mut out = self.render_console_table();
        let _ = writeln!(out, "\n---\n\n## Detailed Evidence\n");
        for r in &self.results {
            let _ = writeln!(out, "### {} — {} (`{}`)\n", r.case_id, r.title, r.status);
            let _ = writeln!(out, "- **Elapsed**: {} ms", r.elapsed_ms);
            let _ = writeln!(out, "- **Summary**: {}\n", r.summary);
            let pretty = serde_json::to_string_pretty(&r.details).unwrap_or_default();
            let _ = writeln!(out, "```json\n{pretty}\n```\n");
        }
        out
    }

    pub fn write_to_run_dir(&self, run_dir: &Path) -> Result<(String, String), String> {
        let md_path = run_dir.join("report.md");
        let json_path = run_dir.join("report.json");
        assert_in_sandbox(&md_path);
        assert_in_sandbox(&json_path);

        let md = self.render_full_markdown();
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize VerifyReport: {e}"))?;

        let mut f_md = File::create(&md_path).map_err(|e| format!("create(report.md): {e}"))?;
        f_md.write_all(md.as_bytes())
            .map_err(|e| format!("write(report.md): {e}"))?;
        f_md.flush().map_err(|e| format!("flush(report.md): {e}"))?;
        f_md.sync_all()
            .map_err(|e| format!("sync_all(report.md): {e}"))?;

        let mut f_json =
            File::create(&json_path).map_err(|e| format!("create(report.json): {e}"))?;
        f_json
            .write_all(json.as_bytes())
            .map_err(|e| format!("write(report.json): {e}"))?;
        f_json
            .flush()
            .map_err(|e| format!("flush(report.json): {e}"))?;
        f_json
            .sync_all()
            .map_err(|e| format!("sync_all(report.json): {e}"))?;

        Ok((
            md_path.to_string_lossy().into_owned(),
            json_path.to_string_lossy().into_owned(),
        ))
    }
}
