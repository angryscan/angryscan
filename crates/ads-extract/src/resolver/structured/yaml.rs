//! Read-only format-aware resolver for `YAML`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::rc::Rc;

use ads_reveal::{LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta};
use saphyr_parser::{BufferedInput, Event as YamlEvent, Parser as YamlParser};

use crate::source::RandomAccessSource;
use crate::structured::JsonPathBuilder;

use super::super::verify_util::CatalogRule;
use super::{
    BestCandidate, SourceUtf8Transcoder, TranscodedChars, last_member_from_json_path,
    read_head_and_detect,
};

const MAX_YAML_DEPTH: usize = 128;
const MAX_ANCHORED_SCALARS: usize = 1024;
const MAX_ANCHORED_SCALAR_BYTES: usize = 4096;
const MAX_YAML_ALIASES: usize = 8192;

enum YamlStackFrame {
    Mapping {
        pushed_path: bool,
        pending_key: Option<String>,
    },
    Sequence {
        pushed_path: bool,
        next_index: u64,
    },
    ComplexKey {
        depth: usize,
    },
}

#[derive(Clone, Copy)]
enum YamlContainerKind {
    Mapping,
    Sequence,
}

struct YamlResolveState {
    stack: Vec<YamlStackFrame>,
    path: JsonPathBuilder,
    anchored: HashMap<usize, String>,
    alias_expansions: usize,
}

impl YamlResolveState {
    fn new() -> Self {
        Self {
            stack: Vec::with_capacity(16),
            path: JsonPathBuilder::new(),
            anchored: HashMap::new(),
            alias_expansions: 0,
        }
    }

    fn reset_document(&mut self) {
        while let Some(frame) = self.stack.pop() {
            if matches!(
                frame,
                YamlStackFrame::Mapping {
                    pushed_path: true,
                    ..
                } | YamlStackFrame::Sequence {
                    pushed_path: true,
                    ..
                }
            ) {
                self.path.pop();
            }
        }
        self.anchored.clear();
        self.alias_expansions = 0;
    }

    fn push_container(&mut self, kind: YamlContainerKind) -> Result<(), Box<ResolveOutcome>> {
        if self.stack.len() >= MAX_YAML_DEPTH {
            return Err(Box::new(ResolveOutcome::IoError(String::from(
                "YAML depth exceeds limit",
            ))));
        }
        if let Some(YamlStackFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth += 1;
            return Ok(());
        }
        let pushed_path = match self.stack.last_mut() {
            None => false,
            Some(YamlStackFrame::Mapping { pending_key, .. }) => {
                if let Some(key) = pending_key.take() {
                    self.path.push_member(&key);
                    true
                } else {
                    self.stack.push(YamlStackFrame::ComplexKey { depth: 1 });
                    return Ok(());
                }
            }
            Some(YamlStackFrame::Sequence { next_index, .. }) => {
                let idx = *next_index;
                *next_index = next_index.saturating_add(1);
                self.path.push_index(idx);
                true
            }
            Some(YamlStackFrame::ComplexKey { .. }) => unreachable!(),
        };
        let frame = match kind {
            YamlContainerKind::Mapping => YamlStackFrame::Mapping {
                pushed_path,
                pending_key: None,
            },
            YamlContainerKind::Sequence => YamlStackFrame::Sequence {
                pushed_path,
                next_index: 0,
            },
        };
        self.stack.push(frame);
        Ok(())
    }

    fn pop_container(&mut self, kind: YamlContainerKind) {
        if let Some(YamlStackFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth -= 1;
            if *depth == 0 {
                self.stack.pop();
                if let Some(YamlStackFrame::Mapping { pending_key, .. }) = self.stack.last_mut() {
                    *pending_key = Some(String::from("_complex_key"));
                }
            }
            return;
        }
        match (kind, self.stack.pop()) {
            (
                YamlContainerKind::Mapping,
                Some(YamlStackFrame::Mapping {
                    pushed_path: true, ..
                }),
            )
            | (
                YamlContainerKind::Sequence,
                Some(YamlStackFrame::Sequence {
                    pushed_path: true, ..
                }),
            ) => {
                self.path.pop();
            }
            _ => {}
        }
    }
}

/// Resolves `YAML` (`[JsonPath { path }]`) using `saphyr_parser` with matching path/alias rules.
pub(crate) fn resolve_yaml_from_source(
    source: &dyn RandomAccessSource,
    json_path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let (encoding, bom_len) = match read_head_and_detect(source, req.encoding.as_deref()) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let io_err: Rc<RefCell<Option<io::Error>>> = Rc::new(RefCell::new(None));
    let transcoder = SourceUtf8Transcoder::new(source, encoding, bom_len);
    let chars = TranscodedChars::new(transcoder, Rc::clone(&io_err));
    let mut parser = YamlParser::new(BufferedInput::new(chars));

    let mut st = YamlResolveState::new();
    let mut best = BestCandidate::empty();

    while let Some(ev_res) = parser.next_event() {
        let (ev, _) = match ev_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(io_e) = io_err.borrow_mut().take() {
                    return ResolveOutcome::IoError(io_e.to_string());
                }
                return ResolveOutcome::IoError(e.to_string());
            }
        };
        match ev {
            YamlEvent::StreamStart | YamlEvent::StreamEnd | YamlEvent::Nothing => {}
            YamlEvent::DocumentStart(_) | YamlEvent::DocumentEnd => st.reset_document(),
            YamlEvent::MappingStart(..) => {
                if let Err(err) = st.push_container(YamlContainerKind::Mapping) {
                    return *err;
                }
            }
            YamlEvent::MappingEnd => st.pop_container(YamlContainerKind::Mapping),
            YamlEvent::SequenceStart(..) => {
                if let Err(err) = st.push_container(YamlContainerKind::Sequence) {
                    return *err;
                }
            }
            YamlEvent::SequenceEnd => st.pop_container(YamlContainerKind::Sequence),
            YamlEvent::Scalar(val, _style, anchor_id, _tag) => {
                let s = val.into_owned();
                if anchor_id != 0
                    && s.len() <= MAX_ANCHORED_SCALAR_BYTES
                    && st.anchored.len() < MAX_ANCHORED_SCALARS
                {
                    st.anchored.insert(anchor_id, s.clone());
                }
                if let Some(stop) = handle_yaml_scalar(
                    s,
                    &mut st.stack,
                    &st.path,
                    json_path,
                    &mut best,
                    req,
                    rule,
                    master_key,
                ) {
                    match stop {
                        Ok(true) => break,
                        Ok(false) => {}
                        Err(err) => return *err,
                    }
                }
            }
            YamlEvent::Alias(anchor_id) => {
                st.alias_expansions = st.alias_expansions.saturating_add(1);
                if st.alias_expansions > MAX_YAML_ALIASES {
                    skip_yaml_alias(&mut st.stack);
                } else if let Some(resolved) = st.anchored.get(&anchor_id).cloned() {
                    if let Some(stop) = handle_yaml_scalar(
                        resolved,
                        &mut st.stack,
                        &st.path,
                        json_path,
                        &mut best,
                        req,
                        rule,
                        master_key,
                    ) {
                        match stop {
                            Ok(true) => break,
                            Ok(false) => {}
                            Err(err) => return *err,
                        }
                    }
                } else {
                    skip_yaml_alias(&mut st.stack);
                }
            }
        }
    }

    if let Some(io_e) = io_err.borrow_mut().take() {
        return ResolveOutcome::IoError(io_e.to_string());
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("yaml")),
        column_name: last_member_from_json_path(json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
}

#[allow(clippy::too_many_arguments)]
fn handle_yaml_scalar(
    val: String,
    stack: &mut [YamlStackFrame],
    path: &JsonPathBuilder,
    target_path: &str,
    best: &mut BestCandidate,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> Option<Result<bool, Box<ResolveOutcome>>> {
    let scalar_path = match stack.last_mut() {
        Some(YamlStackFrame::ComplexKey { .. }) => return None,
        None => path.current(),
        Some(YamlStackFrame::Mapping { pending_key, .. }) => {
            let Some(key) = pending_key.take() else {
                *pending_key = Some(val);
                return None;
            };
            path.format_with_member(&key)
        }
        Some(YamlStackFrame::Sequence { next_index, .. }) => {
            let idx = *next_index;
            *next_index = next_index.saturating_add(1);
            path.format_with_index(idx)
        }
    };
    if scalar_path == target_path && !val.is_empty() {
        Some(best.update_from_text(&val, true, req, rule, master_key))
    } else {
        None
    }
}

fn skip_yaml_alias(stack: &mut [YamlStackFrame]) {
    match stack.last_mut() {
        Some(YamlStackFrame::Mapping { pending_key, .. }) => {
            if pending_key.is_none() {
                *pending_key = Some(String::from("_alias"));
            } else {
                *pending_key = None;
            }
        }
        Some(YamlStackFrame::Sequence { next_index, .. }) => {
            *next_index = next_index.saturating_add(1);
        }
        _ => {}
    }
}
