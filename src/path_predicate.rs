use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use crate::model::SourceId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
    Slt,
    Sle,
    Sgt,
    Sge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitVector {
    pub width: u16,
    pub expression: String,
    pub sources: BTreeSet<SourceId>,
}

impl BitVector {
    pub fn source(source_id: SourceId) -> Result<Self, String> {
        let width = source_width(&source_id)?;
        Ok(Self {
            width,
            expression: variable(&source_id),
            sources: [source_id].into_iter().collect(),
        })
    }

    pub fn constant_le(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > 8 {
            return Err("bitvector constants must contain 1..=8 bytes".to_owned());
        }
        let mut encoded = String::new();
        for byte in bytes.iter().rev() {
            use std::fmt::Write;
            write!(encoded, "{byte:02x}").unwrap();
        }
        Ok(Self {
            width: (bytes.len() * 8) as u16,
            expression: format!("#x{encoded}"),
            sources: BTreeSet::new(),
        })
    }

    pub fn compare(&self, right: &Self, comparison: Comparison) -> Result<PathCondition, String> {
        if self.width == 0 || self.width != right.width {
            return Err("comparison widths differ or are zero".to_owned());
        }
        let operator = match comparison {
            Comparison::Eq => "=",
            Comparison::Ne => "distinct",
            Comparison::Ult => "bvult",
            Comparison::Ule => "bvule",
            Comparison::Ugt => "bvugt",
            Comparison::Uge => "bvuge",
            Comparison::Slt => "bvslt",
            Comparison::Sle => "bvsle",
            Comparison::Sgt => "bvsgt",
            Comparison::Sge => "bvsge",
        };
        let expression = if operator == "=" {
            format!("(= {} {})", self.expression, right.expression)
        } else {
            format!("({operator} {} {})", self.expression, right.expression)
        };
        Ok(PathCondition {
            expression,
            sources: self.sources.union(&right.sources).cloned().collect(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCondition {
    pub expression: String,
    pub sources: BTreeSet<SourceId>,
}

impl PathCondition {
    pub fn and(&self, right: &Self) -> Self {
        Self {
            expression: format!("(and {} {})", self.expression, right.expression),
            sources: self.sources.union(&right.sources).cloned().collect(),
        }
    }
    pub fn invert(&self) -> Self {
        Self {
            expression: format!("(not {})", self.expression),
            sources: self.sources.clone(),
        }
    }
    pub fn declarations(&self) -> Result<String, String> {
        let mut declarations = String::new();
        for source in &self.sources {
            declarations.push_str(&format!(
                "(declare-fun {} () (_ BitVec {}))\n",
                variable(source),
                source_width(source)?
            ));
        }
        Ok(declarations)
    }
}

pub fn variable(source: &SourceId) -> String {
    let canonical = format!(
        "{}:{}:{}:{}",
        source.action_index, source.field, source.offset, source.length
    );
    let digest = Sha256::digest(canonical.as_bytes());
    let mut name = String::from("src_");
    for byte in &digest[..8] {
        use std::fmt::Write;
        write!(name, "{byte:02x}").unwrap();
    }
    name
}

fn source_width(source: &SourceId) -> Result<u16, String> {
    if source.length == 0 || source.length > 8 {
        return Err("MVP solver SourceId width must be 1..=8 bytes".to_owned());
    }
    u16::try_from(source.length * 8).map_err(|_| "SourceId width overflow".to_owned())
}
