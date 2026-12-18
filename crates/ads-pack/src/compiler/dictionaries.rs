//! Recursive dictionary collection, mode-conflict checking, and `BinTable`/`FstSet` compilation.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};

use ads_pattern::{BoundaryRule, PatternSpec};
use ads_validate::{BinTable, FstSet, InMemoryDictionaryProvider, ValidatorSpec};

use crate::model::{RecognizerSpec, TokenRule};

use super::error::CompileError;
use super::gate::DetectorYaml;

const RU_ENDINGS: &[&str] = &[
    "ого", "его", "ому", "ему", "ый", "ий", "ой", "ая", "яя", "ое", "ее", "ые", "ие", "ым", "им",
    "ом", "ем", "ей", "а", "я", "у", "ю", "ы", "и",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinDictMode {
    Raw,
    Lowercase,
    StemRu { case_insensitive: bool },
}

impl BinDictMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Raw => "bin:raw",
            Self::Lowercase => "bin:lowercase",
            Self::StemRu {
                case_insensitive: false,
            } => "bin:word_stem_ru(case_sensitive)",
            Self::StemRu {
                case_insensitive: true,
            } => "bin:word_stem_ru(case_insensitive)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FstDictMode {
    Raw,
    Lowercase,
}

impl FstDictMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Raw => "fst:raw",
            Self::Lowercase => "fst:lowercase",
        }
    }
}

fn register_bin_ref(
    bin_modes: &mut BTreeMap<String, BinDictMode>,
    owners: &mut BTreeMap<String, String>,
    detector_key: &str,
    dict_ref: &str,
    mode: BinDictMode,
) -> Result<(), CompileError> {
    validate_dict_ref(detector_key, dict_ref)?;
    owners
        .entry(dict_ref.to_owned())
        .or_insert_with(|| detector_key.to_owned());
    if let Some(&prev) = bin_modes.get(dict_ref) {
        if prev != mode {
            return Err(CompileError::ConflictingDictionaryMode {
                dict_ref: dict_ref.to_owned(),
                first_mode: String::from(prev.label()),
                second_mode: String::from(mode.label()),
            });
        }
    } else {
        bin_modes.insert(dict_ref.to_owned(), mode);
    }
    Ok(())
}

fn register_fst_ref(
    fst_modes: &mut BTreeMap<String, FstDictMode>,
    owners: &mut BTreeMap<String, String>,
    detector_key: &str,
    dict_ref: &str,
    mode: FstDictMode,
) -> Result<(), CompileError> {
    validate_dict_ref(detector_key, dict_ref)?;
    owners
        .entry(dict_ref.to_owned())
        .or_insert_with(|| detector_key.to_owned());
    if let Some(&prev) = fst_modes.get(dict_ref) {
        if prev != mode {
            return Err(CompileError::ConflictingDictionaryMode {
                dict_ref: dict_ref.to_owned(),
                first_mode: String::from(prev.label()),
                second_mode: String::from(mode.label()),
            });
        }
    } else {
        fst_modes.insert(dict_ref.to_owned(), mode);
    }
    Ok(())
}

fn collect_validator_dict_refs(
    detector_key: &str,
    validators: &[ValidatorSpec],
    bin_modes: &mut BTreeMap<String, BinDictMode>,
    fst_modes: &mut BTreeMap<String, FstDictMode>,
    owners: &mut BTreeMap<String, String>,
) -> Result<(), CompileError> {
    for val in validators {
        match val {
            ValidatorSpec::BinTableLookup { dict_ref, .. }
            | ValidatorSpec::Bip39Checksum { dict_ref } => {
                register_bin_ref(bin_modes, owners, detector_key, dict_ref, BinDictMode::Raw)?;
            }
            ValidatorSpec::FstSetMember { dict_ref, .. } => {
                register_fst_ref(fst_modes, owners, detector_key, dict_ref, FstDictMode::Raw)?;
            }
            ValidatorSpec::TokenSetCheck {
                dict_ref,
                case_fold,
                ..
            } => {
                let mode = if *case_fold {
                    FstDictMode::Lowercase
                } else {
                    FstDictMode::Raw
                };
                register_fst_ref(fst_modes, owners, detector_key, dict_ref, mode)?;
            }
            ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
                collect_validator_dict_refs(
                    detector_key,
                    validators,
                    bin_modes,
                    fst_modes,
                    owners,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_recognizer_dict_refs(
    detector_key: &str,
    recognizer: &RecognizerSpec,
    bin_modes: &mut BTreeMap<String, BinDictMode>,
    fst_modes: &mut BTreeMap<String, FstDictMode>,
    owners: &mut BTreeMap<String, String>,
) -> Result<(), CompileError> {
    match recognizer {
        RecognizerSpec::LiteralSet {
            dict_ref,
            case_insensitive,
            word_stem_ru,
        } => {
            let mode = if *word_stem_ru {
                BinDictMode::StemRu {
                    case_insensitive: *case_insensitive,
                }
            } else if *case_insensitive {
                BinDictMode::Lowercase
            } else {
                BinDictMode::Raw
            };
            register_bin_ref(bin_modes, owners, detector_key, dict_ref, mode)?;
        }
        RecognizerSpec::TokenSequence {
            token_rules,
            stop_dict_ref,
            ..
        } => {
            if let Some(dict_ref) = stop_dict_ref {
                register_fst_ref(
                    fst_modes,
                    owners,
                    detector_key,
                    dict_ref,
                    FstDictMode::Lowercase,
                )?;
            }
            for rule in token_rules {
                if let TokenRule::Dict { dict_ref } = rule {
                    register_fst_ref(
                        fst_modes,
                        owners,
                        detector_key,
                        dict_ref,
                        FstDictMode::Lowercase,
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_cyrillic_char(c: char) -> bool {
    ('\u{0400}'..='\u{04FF}').contains(&c)
}

fn expand_ru_word(word: &str) -> Vec<String> {
    let mut forms = Vec::new();
    forms.push(word.to_owned());
    if word.chars().count() < 3 || !word.chars().any(is_cyrillic_char) {
        return forms;
    }

    let all_upper = word.chars().any(char::is_uppercase) && !word.chars().any(char::is_lowercase);
    let mut stem = word;
    for ending in RU_ENDINGS {
        let matched_stem = if all_upper {
            let upper_ending = ending.to_uppercase();
            word.strip_suffix(upper_ending.as_str())
        } else {
            word.strip_suffix(ending)
        };
        if let Some(stripped) = matched_stem
            && stripped.chars().count() >= 2
        {
            stem = stripped;
            break;
        }
    }

    for ending in RU_ENDINGS {
        let mut form = String::with_capacity(stem.len() + ending.len());
        form.push_str(stem);
        if all_upper {
            form.push_str(&ending.to_uppercase());
        } else {
            form.push_str(ending);
        }
        forms.push(form);
    }
    forms
}

fn expand_ru_phrase(phrase: &str) -> Vec<Vec<u8>> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if words.is_empty() {
        return Vec::new();
    }
    if words.len() == 1 {
        return expand_ru_word(words[0])
            .into_iter()
            .map(String::into_bytes)
            .collect();
    }

    let per_word: Vec<Vec<String>> = words.iter().map(|w| expand_ru_word(w)).collect();
    let stemmable_indices: Vec<usize> = per_word
        .iter()
        .enumerate()
        .filter_map(|(i, forms)| (forms.len() > 1).then_some(i))
        .collect();

    let mut out = Vec::new();
    if stemmable_indices.len() <= 2 {
        let mut current = vec![String::new(); words.len()];
        for (i, forms) in per_word.iter().enumerate() {
            if forms.len() == 1 {
                current[i].clone_from(&forms[0]);
            }
        }
        match stemmable_indices.as_slice() {
            [] => out.push(words.join(" ").into_bytes()),
            [idx0] => {
                for f0 in &per_word[*idx0] {
                    current[*idx0].clone_from(f0);
                    out.push(current.join(" ").into_bytes());
                }
            }
            [idx0, idx1] => {
                for f0 in &per_word[*idx0] {
                    current[*idx0].clone_from(f0);
                    for f1 in &per_word[*idx1] {
                        current[*idx1].clone_from(f1);
                        out.push(current.join(" ").into_bytes());
                    }
                }
            }
            _ => unreachable!(),
        }
    } else {
        out.push(words.join(" ").into_bytes());
        for &idx in &stemmable_indices {
            let mut variant: Vec<&str> = words.clone();
            for f in &per_word[idx] {
                variant[idx] = f.as_str();
                out.push(variant.join(" ").into_bytes());
            }
        }
    }
    out
}

fn transform_bin_entries(raw_lines: &[String], mode: BinDictMode) -> Vec<Vec<u8>> {
    match mode {
        BinDictMode::Raw => raw_lines.iter().map(|s| s.as_bytes().to_vec()).collect(),
        BinDictMode::Lowercase => raw_lines
            .iter()
            .map(|s| s.to_lowercase().into_bytes())
            .collect(),
        BinDictMode::StemRu { case_insensitive } => {
            let mut expanded = Vec::new();
            for line in raw_lines {
                if case_insensitive {
                    let lowered = line.to_lowercase();
                    expanded.extend(expand_ru_phrase(&lowered));
                } else {
                    expanded.extend(expand_ru_phrase(line));
                }
            }
            expanded
        }
    }
}

fn transform_fst_entries(raw_lines: &[String], mode: FstDictMode) -> Vec<Vec<u8>> {
    match mode {
        FstDictMode::Raw => raw_lines.iter().map(|s| s.as_bytes().to_vec()).collect(),
        FstDictMode::Lowercase => raw_lines
            .iter()
            .map(|s| s.to_lowercase().into_bytes())
            .collect(),
    }
}

pub(super) fn compile_dictionaries(
    root: &Path,
    detectors: &[(DetectorYaml, PatternSpec, BoundaryRule)],
) -> Result<InMemoryDictionaryProvider, CompileError> {
    let dict_dir = root.join("dictionaries");
    let mut bin_modes = BTreeMap::new();
    let mut fst_modes = BTreeMap::new();
    let mut owners = BTreeMap::new();

    for (det, _, _) in detectors {
        collect_validator_dict_refs(
            &det.key,
            &det.validators,
            &mut bin_modes,
            &mut fst_modes,
            &mut owners,
        )?;
        if let Some(ext) = &det.external {
            collect_validator_dict_refs(
                &det.key,
                &ext.standalone_validators,
                &mut bin_modes,
                &mut fst_modes,
                &mut owners,
            )?;
        }
        collect_recognizer_dict_refs(
            &det.key,
            &det.recognizer,
            &mut bin_modes,
            &mut fst_modes,
            &mut owners,
        )?;
    }

    let mut provider = InMemoryDictionaryProvider::new();
    let mut parsed_lines: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for dict_ref in owners.keys() {
        let path = dict_dir.join(format!("{dict_ref}.txt"));
        if !path.is_file() {
            let owner = owners.get(dict_ref).cloned().unwrap_or_default();
            return Err(CompileError::MissingDictionary {
                detector_key: owner,
                dict_ref: dict_ref.clone(),
                path,
            });
        }
        let raw = fs::read_to_string(&path)?;
        let lines: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect();
        parsed_lines.insert(dict_ref.clone(), lines);
    }

    for (dict_ref, mode) in &bin_modes {
        if let Some(lines) = parsed_lines.get(dict_ref) {
            let entries = transform_bin_entries(lines, *mode);
            provider.insert_bin_table(dict_ref.clone(), BinTable::from_entries(entries));
        }
    }
    for (dict_ref, mode) in &fst_modes {
        if let Some(lines) = parsed_lines.get(dict_ref) {
            let entries = transform_fst_entries(lines, *mode);
            provider.insert_fst_set(dict_ref.clone(), FstSet::from_entries(entries));
        }
    }

    Ok(provider)
}

fn validate_dict_ref(detector_key: &str, dict_ref: &str) -> Result<(), CompileError> {
    let valid_component = !dict_ref.is_empty()
        && !dict_ref.contains(['/', '\\', ':', '\0'])
        && dict_ref != "."
        && !dict_ref.contains("..")
        && matches!(
            Path::new(dict_ref)
                .components()
                .collect::<Vec<_>>()
                .as_slice(),
            [Component::Normal(_)]
        );
    if !valid_component {
        return Err(CompileError::InvalidDictionaryRef {
            detector_key: detector_key.to_owned(),
            dict_ref: dict_ref.to_owned(),
        });
    }
    Ok(())
}
