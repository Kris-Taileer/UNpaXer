use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Span {
    pub offset: u64,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Complete,
    Partial,
    Rejected,
    Unsupported,
    Limited,
}

#[derive(Debug, Serialize)]
pub struct Artifact {
    pub id: usize,
    pub path: Option<String>,
    pub sha256: Option<String>,
    pub size: u64,
    pub depth: usize,
}

#[derive(Debug, Serialize)]
pub struct Repair {
    pub offset: u64,
    pub before_hex: String,
    pub after_hex: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub source: usize,
    pub format: &'static str,
    pub offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repair: Option<Repair>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Finding {
    pub(crate) fn new(source: usize, format: &'static str, offset: u64) -> Self {
        Self {
            source,
            format,
            offset,
            span: None,
            name: None,
            status: Status::Complete,
            output: None,
            container_offset: None,
            repair: None,
            evidence: Vec::new(),
            detail: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub engine_version: &'static str,
    pub limits: crate::Limits,
    pub artifacts: Vec<Artifact>,
    pub findings: Vec<Finding>,
    pub scanned_bytes: u64,
    pub decoder_input_bytes: u64,
    pub decoded_bytes: u64,
}
