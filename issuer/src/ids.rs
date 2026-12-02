use uuid::Uuid;

use crate::error::AppError;

pub fn new_uuid() -> Uuid {
    Uuid::now_v7()
}

pub fn format_id(prefix: &str, id: Uuid) -> String {
    format!("{prefix}_{id}")
}

pub fn parse_id(prefix: &str, raw: &str) -> Result<Uuid, AppError> {
    let expected = format!("{prefix}_");
    let stripped = raw
        .strip_prefix(&expected)
        .ok_or_else(|| AppError::BadRequest(format!("expected ID with prefix '{prefix}_'")))?;
    Uuid::parse_str(stripped)
        .map_err(|_| AppError::BadRequest(format!("invalid UUID in '{prefix}_' identifier")))
}
