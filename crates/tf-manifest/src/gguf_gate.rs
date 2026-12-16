//! `M11` seven-rule structural GGUF v3 gate.
//!
//! The parser is fully hand-rolled and bounded: all reads check remaining
//! bytes, metadata arrays have a bounded depth and count, tensor sizes use
//! overflow-safe GGML block arithmetic, and zero bytes are never allocated
//! from untrusted lengths. The gate returns typed [`GateRejection`] values
//! for rules `M11.1` through `M11.7` plus malformed/truncated parse errors.

use std::fmt;

const GGUF_VERSION: u32 = 3;
const DEFAULT_ALIGNMENT: u64 = 32;
const MAX_TENSOR_DIMS: u32 = 4;
const MAX_METADATA_DEPTH: usize = 8;
const GGML_TYPE_F16: u32 = 1;
const VALUE_TYPE_STRING: u32 = 8;
const VALUE_TYPE_ARRAY: u32 = 9;
const ALIGNMENT_KEY: &str = "general.alignment";
const CHAT_TEMPLATE_KEY: &str = "tokenizer.chat_template";
const CHAT_TEMPLATE_BASE_KEY: &str = "tokenizer.chat_template_base";
const RESTRICTED_EXTENSIONS: [&str; 7] =
    [".pt", ".pkl", ".bin", ".pth", ".ckpt", ".joblib", ".pickle"];
const URL_SCHEMES: [&str; 6] = ["http:", "https:", "ftp:", "file:", "ws:", "wss:"];
const SHELL_TOKENS: [&str; 9] = [
    "bash",
    "sh -c",
    "curl",
    "wget",
    "powershell",
    "$(",
    "`",
    "exec",
    "system",
];
const ZIP_EOCD_SIG: [u8; 4] = *b"PK\x05\x06";
const ZIP_CD_SIG: [u8; 4] = *b"PK\x01\x02";
const ZIP_LFH_SIG: [u8; 4] = *b"PK\x03\x04";
const ZIP_EOCD_LEN: usize = 22;
const ZIP_CD_FIXED_LEN: usize = 46;
const ZIP_LFH_FIXED_LEN: usize = 30;
const ZIP_EOCD_WINDOW: usize = 65_557;

/// Provenance declaration for an artifact being verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Provenance {
    /// True when the caller declares weights-only loading provenance.
    pub weights_only: bool,
}

/// Options controlling [`verify_artifact`] and [`verify_gguf_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GateOptions<'a> {
    /// Optional caller-supplied base chat template to compare against.
    pub base_chat_template: Option<&'a str>,
    /// Artifact provenance controlling `M11.7`.
    pub provenance: Provenance,
}

/// Typed `M11` rule rejection or malformed/truncated parse failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRejection {
    /// `M11.1`: tensor data does not end exactly at EOF.
    TensorDataEndMismatch,
    /// `M11.2`: declared alignment is invalid or does not match layout/offsets.
    AlignmentMismatch,
    /// `M11.3`: a non-zero byte appeared in an alignment padding region.
    NonZeroPadding,
    /// `M11.4`: an F16 element or quantized F16 scale was negative zero.
    NegativeZeroScale,
    /// `M11.5`: the artifact is simultaneously a valid ZIP archive.
    ZipPolyglot,
    /// `M11.6`: a changed or unbased chat template contains a poison pattern.
    ChatTemplatePoisoned,
    /// `M11.7`: restricted extension or pickle magic without `weights_only`.
    UnverifiedPickle,
    /// The input is syntactically malformed GGUF (magic, version, types, shape).
    Malformed,
    /// The input ended before a declared structure or value was complete.
    Truncated,
}

const RULE_CODES: [(GateRejection, &str); 7] = [
    (GateRejection::TensorDataEndMismatch, "M11.1"),
    (GateRejection::AlignmentMismatch, "M11.2"),
    (GateRejection::NonZeroPadding, "M11.3"),
    (GateRejection::NegativeZeroScale, "M11.4"),
    (GateRejection::ZipPolyglot, "M11.5"),
    (GateRejection::ChatTemplatePoisoned, "M11.6"),
    (GateRejection::UnverifiedPickle, "M11.7"),
];

impl GateRejection {
    /// Returns the `M11.1`..`M11.7` rule code, or `None` for malformed/truncated
    /// parse errors.
    #[must_use]
    pub fn rule_code(&self) -> Option<&'static str> {
        RULE_CODES
            .iter()
            .find_map(|&(variant, code)| (*self == variant).then_some(code))
    }
}

impl fmt::Display for GateRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for GateRejection {}

/// Summary of a structurally valid GGUF artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgufSummary {
    /// GGUF format version (currently `3`).
    pub version: u32,
    /// Declared tensor count.
    pub tensor_count: u64,
    /// Declared metadata key/value count.
    pub metadata_kv_count: u64,
    /// Alignment declared by `general.alignment` (default `32`).
    pub declared_alignment: u64,
    /// Number of bytes in the header alignment padding region.
    pub padding_bytes: u64,
    /// Absolute byte offset where tensor data begins.
    pub data_start: u64,
    /// Byte offset where tensor data ends (must equal `file_size`).
    pub tensor_data_end: u64,
    /// Input artifact length in bytes.
    pub file_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScaleField {
    offset: usize,
    width: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TensorType {
    block_size: u64,
    type_size: u64,
    scale_fields: &'static [ScaleField],
}

const NO_SCALES: &[ScaleField] = &[];
const SCALE_D0: &[ScaleField] = &[ScaleField {
    offset: 0,
    width: 2,
}];
const SCALE_D0_DMIN0: &[ScaleField] = &[
    ScaleField {
        offset: 0,
        width: 2,
    },
    ScaleField {
        offset: 2,
        width: 2,
    },
];
const SCALE_Q2_K: &[ScaleField] = &[
    ScaleField {
        offset: 80,
        width: 2,
    },
    ScaleField {
        offset: 82,
        width: 2,
    },
];
const SCALE_Q3_K: &[ScaleField] = &[ScaleField {
    offset: 108,
    width: 2,
}];
const SCALE_Q6_K: &[ScaleField] = &[ScaleField {
    offset: 208,
    width: 2,
}];
const SCALE_Q8_K: &[ScaleField] = &[ScaleField {
    offset: 0,
    width: 4,
}];
const SCALE_TQ1_0: &[ScaleField] = &[ScaleField {
    offset: 52,
    width: 2,
}];
const SCALE_TQ2_0: &[ScaleField] = &[ScaleField {
    offset: 64,
    width: 2,
}];

const fn tensor_type(
    block_size: u64,
    type_size: u64,
    scale_fields: &'static [ScaleField],
) -> Option<TensorType> {
    Some(TensorType {
        block_size,
        type_size,
        scale_fields,
    })
}

const TENSOR_TYPES: [Option<TensorType>; 44] = [
    tensor_type(1, 4, NO_SCALES),
    tensor_type(1, 2, NO_SCALES),
    tensor_type(32, 18, SCALE_D0),
    tensor_type(32, 20, SCALE_D0_DMIN0),
    None,
    None,
    tensor_type(32, 22, SCALE_D0),
    tensor_type(32, 24, SCALE_D0_DMIN0),
    tensor_type(32, 34, SCALE_D0),
    tensor_type(32, 36, SCALE_D0_DMIN0),
    tensor_type(256, 84, SCALE_Q2_K),
    tensor_type(256, 110, SCALE_Q3_K),
    tensor_type(256, 144, SCALE_D0_DMIN0),
    tensor_type(256, 176, SCALE_D0_DMIN0),
    tensor_type(256, 210, SCALE_Q6_K),
    tensor_type(256, 292, SCALE_Q8_K),
    tensor_type(256, 66, SCALE_D0),
    tensor_type(256, 74, SCALE_D0),
    tensor_type(256, 98, SCALE_D0),
    tensor_type(256, 66, SCALE_D0),
    tensor_type(32, 18, SCALE_D0),
    tensor_type(256, 110, SCALE_D0),
    tensor_type(256, 82, SCALE_D0),
    tensor_type(256, 136, SCALE_D0),
    tensor_type(1, 1, NO_SCALES),
    tensor_type(1, 2, NO_SCALES),
    tensor_type(1, 4, NO_SCALES),
    tensor_type(1, 8, NO_SCALES),
    tensor_type(1, 8, NO_SCALES),
    tensor_type(256, 56, NO_SCALES),
    tensor_type(1, 2, NO_SCALES),
    None,
    None,
    None,
    tensor_type(256, 54, SCALE_TQ1_0),
    tensor_type(256, 66, SCALE_TQ2_0),
    None,
    None,
    None,
    tensor_type(32, 17, NO_SCALES),
    tensor_type(64, 36, NO_SCALES),
    tensor_type(128, 18, SCALE_D0),
    tensor_type(64, 18, SCALE_D0),
    tensor_type(1, 1, NO_SCALES),
];

fn tensor_type_info(type_id: u32) -> Option<TensorType> {
    TENSOR_TYPES.get(type_id as usize).copied().flatten()
}

const METADATA_FIXED_SIZES: [Option<usize>; 13] = [
    Some(1),
    Some(1),
    Some(2),
    Some(2),
    Some(4),
    Some(4),
    Some(4),
    Some(1),
    None,
    None,
    Some(8),
    Some(8),
    Some(8),
];

fn fixed_metadata_size(value_type: u32) -> Option<usize> {
    METADATA_FIXED_SIZES
        .get(value_type as usize)
        .copied()
        .flatten()
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn position(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], GateRejection> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(GateRejection::Malformed)?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(GateRejection::Truncated)?;
        self.position = end;
        Ok(slice)
    }

    fn skip(&mut self, length: usize) -> Result<(), GateRejection> {
        self.take(length)?;
        Ok(())
    }

    fn read_u32(&mut self) -> Result<u32, GateRejection> {
        let mut raw = [0_u8; 4];
        raw.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(raw))
    }

    fn read_u64(&mut self) -> Result<u64, GateRejection> {
        let mut raw = [0_u8; 8];
        raw.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(raw))
    }

    fn read_string_bytes(&mut self) -> Result<&'a [u8], GateRejection> {
        let length = self.read_u64()?;
        if length > self.remaining() as u64 {
            return Err(GateRejection::Truncated);
        }
        self.take(length as usize)
    }

    fn read_utf8(&mut self) -> Result<&'a str, GateRejection> {
        let bytes = self.read_string_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| GateRejection::Malformed)
    }

    fn read_owned_string(&mut self) -> Result<String, GateRejection> {
        Ok(self.read_utf8()?.to_owned())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Metadata {
    alignment: u64,
    chat_template: Option<String>,
    chat_template_base: Option<String>,
}

impl Metadata {
    fn new() -> Self {
        Self {
            alignment: DEFAULT_ALIGNMENT,
            chat_template: None,
            chat_template_base: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TensorInfo {
    type_id: u32,
    tensor_type: TensorType,
    offset: u64,
    data_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Layout {
    data_start: u64,
    tensor_data_end: u64,
    padding_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedGguf {
    version: u32,
    tensor_count: u64,
    metadata_kv_count: u64,
    alignment: u64,
    chat_template: Option<String>,
    chat_template_base: Option<String>,
    tensors: Vec<TensorInfo>,
    header_end: usize,
}

fn read_alignment(reader: &mut Reader<'_>, value_type: u32) -> Result<u64, GateRejection> {
    match value_type {
        4 => Ok(u64::from(reader.read_u32()?)),
        10 => reader.read_u64(),
        _ => Err(GateRejection::Malformed),
    }
}

fn read_template_value(reader: &mut Reader<'_>, value_type: u32) -> Result<String, GateRejection> {
    if value_type != VALUE_TYPE_STRING {
        return Err(GateRejection::Malformed);
    }
    reader.read_owned_string()
}

fn apply_metadata(
    reader: &mut Reader<'_>,
    key: &str,
    value_type: u32,
    metadata: &mut Metadata,
) -> Result<(), GateRejection> {
    if key == ALIGNMENT_KEY {
        metadata.alignment = read_alignment(reader, value_type)?;
        return Ok(());
    }
    if key == CHAT_TEMPLATE_KEY {
        metadata.chat_template = Some(read_template_value(reader, value_type)?);
        return Ok(());
    }
    if key == CHAT_TEMPLATE_BASE_KEY {
        metadata.chat_template_base = Some(read_template_value(reader, value_type)?);
        return Ok(());
    }
    skip_metadata_value(reader, value_type, 0)
}

fn parse_metadata(reader: &mut Reader<'_>, kv_count: u64) -> Result<Metadata, GateRejection> {
    let mut metadata = Metadata::new();
    for _ in 0..kv_count {
        let key = reader.read_utf8()?;
        let value_type = reader.read_u32()?;
        apply_metadata(reader, key, value_type, &mut metadata)?;
    }
    Ok(metadata)
}

fn skip_metadata_value(
    reader: &mut Reader<'_>,
    value_type: u32,
    depth: usize,
) -> Result<(), GateRejection> {
    if depth > MAX_METADATA_DEPTH {
        return Err(GateRejection::Malformed);
    }
    if value_type == VALUE_TYPE_STRING {
        reader.read_string_bytes()?;
        return Ok(());
    }
    if value_type == VALUE_TYPE_ARRAY {
        return skip_metadata_array(reader, depth + 1);
    }
    let size = fixed_metadata_size(value_type).ok_or(GateRejection::Malformed)?;
    reader.skip(size)
}

fn skip_metadata_array(reader: &mut Reader<'_>, depth: usize) -> Result<(), GateRejection> {
    let element_type = reader.read_u32()?;
    let count = reader.read_u64()?;
    if count > reader.remaining() as u64 {
        return Err(GateRejection::Truncated);
    }
    for _ in 0..count {
        skip_metadata_value(reader, element_type, depth)?;
    }
    Ok(())
}

fn parse_gguf(bytes: &[u8]) -> Result<ParsedGguf, GateRejection> {
    let mut reader = Reader::new(bytes);
    if reader.take(4)? != b"GGUF" {
        return Err(GateRejection::Malformed);
    }
    let version = reader.read_u32()?;
    if version != GGUF_VERSION {
        return Err(GateRejection::Malformed);
    }
    let tensor_count = reader.read_u64()?;
    let metadata_kv_count = reader.read_u64()?;
    let metadata = parse_metadata(&mut reader, metadata_kv_count)?;
    let tensors = parse_tensors(&mut reader, tensor_count)?;
    Ok(ParsedGguf {
        version,
        tensor_count,
        metadata_kv_count,
        alignment: metadata.alignment,
        chat_template: metadata.chat_template,
        chat_template_base: metadata.chat_template_base,
        tensors,
        header_end: reader.position(),
    })
}

fn parse_tensors(reader: &mut Reader<'_>, count: u64) -> Result<Vec<TensorInfo>, GateRejection> {
    let mut tensors = Vec::new();
    for _ in 0..count {
        tensors.push(parse_tensor_info(reader)?);
    }
    Ok(tensors)
}

fn parse_tensor_info(reader: &mut Reader<'_>) -> Result<TensorInfo, GateRejection> {
    let _name = reader.read_utf8()?;
    let dimensions = reader.read_u32()?;
    if dimensions == 0 || dimensions > MAX_TENSOR_DIMS {
        return Err(GateRejection::Malformed);
    }
    let elements = read_tensor_elements(reader, dimensions)?;
    let type_id = reader.read_u32()?;
    let offset = reader.read_u64()?;
    let tensor_type = tensor_type_info(type_id).ok_or(GateRejection::Malformed)?;
    let data_size = tensor_data_size(elements, tensor_type)?;
    Ok(TensorInfo {
        type_id,
        tensor_type,
        offset,
        data_size,
    })
}

fn read_tensor_elements(reader: &mut Reader<'_>, dimensions: u32) -> Result<u64, GateRejection> {
    let mut elements = 1_u64;
    for _ in 0..dimensions {
        let dimension = reader.read_u64()?;
        if dimension == 0 {
            return Err(GateRejection::Malformed);
        }
        elements = elements
            .checked_mul(dimension)
            .ok_or(GateRejection::Malformed)?;
    }
    Ok(elements)
}

fn tensor_data_size(elements: u64, tensor_type: TensorType) -> Result<u64, GateRejection> {
    if !elements.is_multiple_of(tensor_type.block_size) {
        return Err(GateRejection::Malformed);
    }
    let blocks = elements / tensor_type.block_size;
    blocks
        .checked_mul(tensor_type.type_size)
        .ok_or(GateRejection::Malformed)
}

fn alignment_is_valid(alignment: u64) -> bool {
    alignment != 0 && alignment.is_power_of_two()
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    let mask = alignment.checked_sub(1)?;
    let adjusted = value.checked_add(mask)?;
    Some(adjusted & !mask)
}

fn validate_alignment(parsed: &ParsedGguf) -> Result<(), GateRejection> {
    if !alignment_is_valid(parsed.alignment) {
        return Err(GateRejection::AlignmentMismatch);
    }
    if parsed
        .tensors
        .iter()
        .any(|tensor| tensor.offset % parsed.alignment != 0)
    {
        return Err(GateRejection::AlignmentMismatch);
    }
    Ok(())
}

fn tensor_extent(tensors: &[TensorInfo]) -> Result<u64, GateRejection> {
    let mut max_end = 0_u64;
    for tensor in tensors {
        let end = tensor
            .offset
            .checked_add(tensor.data_size)
            .ok_or(GateRejection::Malformed)?;
        max_end = max_end.max(end);
    }
    Ok(max_end)
}

fn alignment_layout_matches(
    tensors: &[TensorInfo],
    header_end: u64,
    max_end: u64,
    file_size: u64,
    alignment: u64,
) -> bool {
    let Some(start) = align_up(header_end, alignment) else {
        return false;
    };
    if start.checked_add(max_end) != Some(file_size) {
        return false;
    }
    tensors.iter().all(|tensor| tensor.offset % alignment == 0)
}

fn alternate_alignment_matches(
    tensors: &[TensorInfo],
    header_end: u64,
    max_end: u64,
    file_size: u64,
    declared: u64,
) -> bool {
    for exponent in 0..63_u32 {
        let candidate = 1_u64 << exponent;
        if candidate == declared {
            continue;
        }
        if alignment_layout_matches(tensors, header_end, max_end, file_size, candidate) {
            return true;
        }
    }
    false
}

fn verify_layout(parsed: &ParsedGguf, file_size: u64) -> Result<Layout, GateRejection> {
    validate_alignment(parsed)?;
    let max_end = tensor_extent(&parsed.tensors)?;
    let header_end = parsed.header_end as u64;
    let data_start =
        align_up(header_end, parsed.alignment).ok_or(GateRejection::AlignmentMismatch)?;
    let expected_end = data_start
        .checked_add(max_end)
        .ok_or(GateRejection::AlignmentMismatch)?;
    if expected_end != file_size {
        if alternate_alignment_matches(
            &parsed.tensors,
            header_end,
            max_end,
            file_size,
            parsed.alignment,
        ) {
            return Err(GateRejection::AlignmentMismatch);
        }
        return Err(GateRejection::TensorDataEndMismatch);
    }
    Ok(Layout {
        data_start,
        tensor_data_end: expected_end,
        padding_bytes: data_start - header_end,
    })
}

fn tensor_ranges(parsed: &ParsedGguf, layout: Layout) -> Vec<(usize, usize)> {
    parsed
        .tensors
        .iter()
        .map(|tensor| {
            let start = layout.data_start + tensor.offset;
            (start as usize, (start + tensor.data_size) as usize)
        })
        .collect()
}

fn check_zero_region(bytes: &[u8], start: usize, end: usize) -> Result<(), GateRejection> {
    let Some(slice) = bytes.get(start..end) else {
        return Err(GateRejection::Malformed);
    };
    if slice.iter().any(|&byte| byte != 0) {
        return Err(GateRejection::NonZeroPadding);
    }
    Ok(())
}

fn verify_padding_zero(
    bytes: &[u8],
    parsed: &ParsedGguf,
    layout: Layout,
) -> Result<(), GateRejection> {
    check_zero_region(bytes, parsed.header_end, layout.data_start as usize)?;
    let mut ranges = tensor_ranges(parsed, layout);
    ranges.sort_unstable_by_key(|range| range.0);
    let mut cursor = layout.data_start as usize;
    for (start, end) in ranges {
        if start < cursor {
            return Err(GateRejection::Malformed);
        }
        check_zero_region(bytes, cursor, start)?;
        cursor = end;
    }
    check_zero_region(bytes, cursor, layout.tensor_data_end as usize)
}

fn field_is_negative_zero(bytes: &[u8]) -> bool {
    match bytes.split_last() {
        Some((&0x80, prefix)) => prefix.iter().all(|&byte| byte == 0),
        _ => false,
    }
}

fn contains_f16_negative_zero(data: &[u8]) -> bool {
    data.as_chunks::<2>().0.contains(&[0x00_u8, 0x80_u8])
}

fn has_negative_zero_scale(data: &[u8], tensor_type: TensorType) -> bool {
    let type_size = tensor_type.type_size as usize;
    for block in data.chunks_exact(type_size) {
        for field in tensor_type.scale_fields {
            let end = field.offset + field.width;
            if field_is_negative_zero(&block[field.offset..end]) {
                return true;
            }
        }
    }
    false
}

fn tensor_has_negative_zero(data: &[u8], tensor: TensorInfo) -> bool {
    if tensor.type_id == GGML_TYPE_F16 {
        return contains_f16_negative_zero(data);
    }
    if tensor.tensor_type.scale_fields.is_empty() {
        return false;
    }
    has_negative_zero_scale(data, tensor.tensor_type)
}

fn verify_negative_zero(
    bytes: &[u8],
    parsed: &ParsedGguf,
    layout: Layout,
) -> Result<(), GateRejection> {
    for tensor in &parsed.tensors {
        let start = (layout.data_start + tensor.offset) as usize;
        let end = start + tensor.data_size as usize;
        let Some(data) = bytes.get(start..end) else {
            return Err(GateRejection::Malformed);
        };
        if tensor_has_negative_zero(data, *tensor) {
            return Err(GateRejection::NegativeZeroScale);
        }
    }
    Ok(())
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let raw: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let raw: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZipEocd {
    entries: usize,
    cd_start: usize,
    concat: usize,
}

struct ZipEocdFields {
    disk: u16,
    cd_disk: u16,
    disk_entries: u16,
    total_entries: u16,
    cd_size: usize,
    cd_offset: usize,
    comment_length: usize,
}

fn read_zip_eocd_fields(tail: &[u8]) -> Option<ZipEocdFields> {
    if tail.get(..4)? != ZIP_EOCD_SIG {
        return None;
    }
    Some(ZipEocdFields {
        disk: read_u16_at(tail, 4)?,
        cd_disk: read_u16_at(tail, 6)?,
        disk_entries: read_u16_at(tail, 8)?,
        total_entries: read_u16_at(tail, 10)?,
        cd_size: read_u32_at(tail, 12)? as usize,
        cd_offset: read_u32_at(tail, 16)? as usize,
        comment_length: usize::from(read_u16_at(tail, 20)?),
    })
}

fn zip_eocd_single_disk(fields: &ZipEocdFields) -> bool {
    fields.disk == 0 && fields.cd_disk == 0 && fields.disk_entries == fields.total_entries
}

fn zip_eocd_layout(bytes_len: usize, eocd: usize, fields: &ZipEocdFields) -> Option<ZipEocd> {
    if eocd
        .checked_add(ZIP_EOCD_LEN)?
        .checked_add(fields.comment_length)?
        != bytes_len
    {
        return None;
    }
    if fields.cd_size < ZIP_CD_FIXED_LEN {
        return None;
    }
    if usize::from(fields.total_entries) > fields.cd_size / ZIP_CD_FIXED_LEN {
        return None;
    }
    let cd_start = eocd.checked_sub(fields.cd_size)?;
    let concat = cd_start.checked_sub(fields.cd_offset)?;
    Some(ZipEocd {
        entries: usize::from(fields.total_entries),
        cd_start,
        concat,
    })
}

fn parse_zip_eocd(bytes: &[u8], eocd: usize) -> Option<ZipEocd> {
    let tail = bytes.get(eocd..eocd.checked_add(ZIP_EOCD_LEN)?)?;
    let fields = read_zip_eocd_fields(tail)?;
    if !zip_eocd_single_disk(&fields) || fields.total_entries == 0 {
        return None;
    }
    zip_eocd_layout(bytes.len(), eocd, &fields)
}

fn validate_zip_local_header(bytes: &[u8], local: usize, cd_name: &[u8]) -> Option<()> {
    let header = bytes.get(local..local.checked_add(ZIP_LFH_FIXED_LEN)?)?;
    if header[..4] != ZIP_LFH_SIG {
        return None;
    }
    let name_length = usize::from(read_u16_at(header, 26)?);
    let extra_length = usize::from(read_u16_at(header, 28)?);
    let name_start = local.checked_add(ZIP_LFH_FIXED_LEN)?;
    let name_end = name_start.checked_add(name_length)?;
    let extra_end = name_end.checked_add(extra_length)?;
    let name = bytes.get(name_start..name_end)?;
    bytes.get(name_end..extra_end)?;
    if name != cd_name {
        return None;
    }
    Some(())
}

fn validate_zip_cd_entry(
    bytes: &[u8],
    cursor: usize,
    cd_end: usize,
    concat: usize,
) -> Option<usize> {
    let header = bytes.get(cursor..cursor.checked_add(ZIP_CD_FIXED_LEN)?)?;
    if header[..4] != ZIP_CD_SIG {
        return None;
    }
    let name_length = usize::from(read_u16_at(header, 28)?);
    let extra_length = usize::from(read_u16_at(header, 30)?);
    let comment_length = usize::from(read_u16_at(header, 32)?);
    let entry_end = cursor
        .checked_add(ZIP_CD_FIXED_LEN)?
        .checked_add(name_length)?
        .checked_add(extra_length)?
        .checked_add(comment_length)?;
    if entry_end > cd_end {
        return None;
    }
    let name_start = cursor.checked_add(ZIP_CD_FIXED_LEN)?;
    let cd_name = bytes.get(name_start..name_start.checked_add(name_length)?)?;
    let local_offset = read_u32_at(header, 42)? as usize;
    let local = local_offset.checked_add(concat)?;
    validate_zip_local_header(bytes, local, cd_name)?;
    Some(entry_end)
}

fn validate_zip_archive(bytes: &[u8], eocd: usize) -> bool {
    let Some(info) = parse_zip_eocd(bytes, eocd) else {
        return false;
    };
    let mut cursor = info.cd_start;
    for _ in 0..info.entries {
        let Some(next) = validate_zip_cd_entry(bytes, cursor, eocd, info.concat) else {
            return false;
        };
        cursor = next;
    }
    cursor == eocd
}

fn is_zip_polyglot(bytes: &[u8]) -> bool {
    let Some(last) = bytes.len().checked_sub(ZIP_EOCD_LEN) else {
        return false;
    };
    let earliest = bytes.len().saturating_sub(ZIP_EOCD_WINDOW);
    for eocd in (earliest..=last).rev() {
        if validate_zip_archive(bytes, eocd) {
            return true;
        }
    }
    false
}

fn contains_dangerous_url(lower: &str) -> bool {
    URL_SCHEMES.iter().any(|scheme| lower.contains(scheme))
}

fn contains_shell_token(lower: &str) -> bool {
    SHELL_TOKENS.iter().any(|token| lower.contains(token))
}

fn tag_is_branch(tag: &str) -> bool {
    let trimmed = tag.trim_start_matches(|character: char| {
        character.is_whitespace() || character == '-' || character == '+'
    });
    matches!(
        trimmed
            .split(|character: char| !character.is_ascii_alphabetic())
            .next(),
        Some("if" | "elif")
    )
}

fn contains_message_content_branch(lower: &str) -> bool {
    for chunk in lower.split("{%").skip(1) {
        let tag = chunk.split("%}").next().map_or(chunk, |value| value);
        if tag.contains("message.content") && tag_is_branch(tag) {
            return true;
        }
    }
    false
}

fn chat_template_is_poisoned(lower: &str) -> bool {
    contains_dangerous_url(lower)
        || contains_shell_token(lower)
        || contains_message_content_branch(lower)
}

fn verify_chat_template(
    parsed: &ParsedGguf,
    options: &GateOptions<'_>,
) -> Result<(), GateRejection> {
    let Some(template) = parsed.chat_template.as_deref() else {
        return Ok(());
    };
    let base = options
        .base_chat_template
        .or(parsed.chat_template_base.as_deref());
    if base == Some(template) {
        return Ok(());
    }
    let lower = template.to_ascii_lowercase();
    if chat_template_is_poisoned(&lower) {
        return Err(GateRejection::ChatTemplatePoisoned);
    }
    Ok(())
}

fn is_restricted_extension(filename_or_path: &str) -> bool {
    let basename = filename_or_path
        .rsplit(['/', '\\'])
        .next()
        .map_or(filename_or_path, |value| value);
    let Some(dot) = basename.rfind('.') else {
        return false;
    };
    let extension = &basename[dot..];
    RESTRICTED_EXTENSIONS
        .iter()
        .any(|candidate| extension.eq_ignore_ascii_case(candidate))
}

fn is_pickle_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x80 && (0x02..=0x05).contains(&bytes[1])
}

/// Verifies an artifact filename/path and bytes against all `M11` rules.
///
/// `M11.7` extension and pickle-magic checks run before GGUF parsing; other
/// rules run in numeric order through the structural gate.
pub fn verify_artifact(
    filename_or_path: &str,
    bytes: &[u8],
    options: &GateOptions<'_>,
) -> Result<GgufSummary, GateRejection> {
    if !options.provenance.weights_only && is_restricted_extension(filename_or_path) {
        return Err(GateRejection::UnverifiedPickle);
    }
    verify_gguf_bytes(bytes, options)
}

/// Verifies raw GGUF bytes against all `M11` rules except the filename
/// extension check (pickle magic, layout, padding, negative zero, ZIP
/// polyglot, and chat-template checks still apply).
pub fn verify_gguf_bytes(
    bytes: &[u8],
    options: &GateOptions<'_>,
) -> Result<GgufSummary, GateRejection> {
    if !options.provenance.weights_only && is_pickle_magic(bytes) {
        return Err(GateRejection::UnverifiedPickle);
    }
    let parsed = parse_gguf(bytes)?;
    let file_size = bytes.len() as u64;
    let layout = verify_layout(&parsed, file_size)?;
    verify_padding_zero(bytes, &parsed, layout)?;
    verify_negative_zero(bytes, &parsed, layout)?;
    if is_zip_polyglot(bytes) {
        return Err(GateRejection::ZipPolyglot);
    }
    verify_chat_template(&parsed, options)?;
    Ok(GgufSummary {
        version: parsed.version,
        tensor_count: parsed.tensor_count,
        metadata_kv_count: parsed.metadata_kv_count,
        declared_alignment: parsed.alignment,
        padding_bytes: layout.padding_bytes,
        data_start: layout.data_start,
        tensor_data_end: layout.tensor_data_end,
        file_size,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_ALIGNMENT, GateOptions, GateRejection, Layout, Metadata, ParsedGguf, Provenance,
        Reader, ScaleField, TensorInfo, TensorType, ZipEocd, align_up, alignment_is_valid,
        alignment_layout_matches, alternate_alignment_matches, apply_metadata,
        chat_template_is_poisoned, check_zero_region, contains_dangerous_url,
        contains_f16_negative_zero, contains_message_content_branch, contains_shell_token,
        field_is_negative_zero, fixed_metadata_size, has_negative_zero_scale, is_pickle_magic,
        is_restricted_extension, is_zip_polyglot, parse_gguf, parse_metadata, parse_tensor_info,
        parse_tensors, parse_zip_eocd, read_alignment, read_template_value, read_tensor_elements,
        read_u16_at, read_u32_at, skip_metadata_array, skip_metadata_value, tag_is_branch,
        tensor_data_size, tensor_extent, tensor_type_info, validate_alignment,
        validate_zip_archive, validate_zip_cd_entry, validate_zip_local_header, verify_artifact,
        verify_chat_template, verify_gguf_bytes, verify_layout, verify_negative_zero,
        verify_padding_zero,
    };

    trait OsOk {
        fn os_ok(self);
    }

    impl<T> OsOk for Result<T, GateRejection> {
        fn os_ok(self) {
            if let Err(error) = self {
                panic!("expected ok: {error:?}");
            }
        }
    }

    fn put_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn put_str(out: &mut Vec<u8>, value: &str) {
        put_u64(out, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    }

    fn string_bytes(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        put_str(&mut out, value);
        out
    }

    fn tensor(type_id: u32, offset: u64, data_size: u64) -> TensorInfo {
        let tensor_type = match tensor_type_info(type_id) {
            Some(item) => item,
            None => panic!("type {type_id}"),
        };
        TensorInfo {
            type_id,
            tensor_type,
            offset,
            data_size,
        }
    }

    fn parsed_with(tensors: Vec<TensorInfo>, header_end: usize, alignment: u64) -> ParsedGguf {
        ParsedGguf {
            version: 3,
            tensor_count: tensors.len() as u64,
            metadata_kv_count: 0,
            alignment,
            chat_template: None,
            chat_template_base: None,
            tensors,
            header_end,
        }
    }

    fn options() -> GateOptions<'static> {
        GateOptions::default()
    }

    #[test]
    fn reader_primitives_utf8_and_errors_are_bounded() {
        let mut reader = Reader::new(&[0x11, 0x22, 0x33, 0x44, 0x01, 0x00, 0x02, 0x00]);
        assert_eq!(reader.position(), 0);
        assert_eq!(reader.remaining(), 8);
        assert_eq!(reader.read_u32(), Ok(0x4433_2211));
        assert_eq!(reader.read_u32(), Ok(0x0002_0001));
        assert_eq!(reader.remaining(), 0);
        assert_eq!(reader.take(1), Err(GateRejection::Truncated));

        let mut reader = Reader::new(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'h', b'i']);
        assert_eq!(reader.read_utf8(), Ok("hi"));
        let mut reader = Reader::new(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe]);
        assert_eq!(reader.read_utf8(), Err(GateRejection::Malformed));
        let mut reader = Reader::new(&[0x05, 0, 0, 0, 0, 0, 0, 0, b'h', b'i']);
        assert_eq!(reader.read_utf8(), Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[0xff; 8]);
        assert_eq!(reader.read_utf8(), Err(GateRejection::Truncated));

        let mut reader = Reader::new(&[1, 2, 3]);
        reader.skip(3).os_ok();
        assert_eq!(reader.position(), 3);
        assert_eq!(reader.skip(1), Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[1, 2]);
        assert_eq!(reader.take(usize::MAX), Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[1]);
        assert_eq!(reader.take(2), Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[1]);
        assert_eq!(reader.read_u32(), Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[1]);
        assert_eq!(reader.read_u64(), Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(reader.read_u64(), Ok(0x0807_0605_0403_0201));
        let mut reader = Reader::new(b"\x03abc");
        assert_eq!(reader.read_owned_string(), Err(GateRejection::Truncated));
        let data = string_bytes("abc");
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_owned_string(), Ok("abc".to_string()));
        let mut reader = Reader::new(&[]);
        let err = reader.take(usize::MAX);
        assert_eq!(err, Err(GateRejection::Truncated));
        let mut reader = Reader::new(&[0_u8]);
        reader.position = usize::MAX;
        assert_eq!(reader.take(1), Err(GateRejection::Malformed));
    }

    #[test]
    fn metadata_skipping_covers_every_type_and_depth_limit() {
        for (rejection, expected) in [
            (GateRejection::TensorDataEndMismatch, Some("M11.1")),
            (GateRejection::AlignmentMismatch, Some("M11.2")),
            (GateRejection::NonZeroPadding, Some("M11.3")),
            (GateRejection::NegativeZeroScale, Some("M11.4")),
            (GateRejection::ZipPolyglot, Some("M11.5")),
            (GateRejection::ChatTemplatePoisoned, Some("M11.6")),
            (GateRejection::UnverifiedPickle, Some("M11.7")),
        ] {
            assert_eq!(rejection.rule_code(), expected);
            assert_eq!(rejection.to_string(), format!("{rejection:?}"));
        }
        assert_eq!(GateRejection::Malformed.rule_code(), None);
        assert_eq!(GateRejection::Truncated.rule_code(), None);

        for value_type in 0..=12_u32 {
            if value_type == 8 {
                let data = string_bytes("hi");
                let mut reader = Reader::new(&data);
                skip_metadata_value(&mut reader, value_type, 0).os_ok();
                assert_eq!(reader.remaining(), 0);
            } else if value_type == 9 {
                let mut data = Vec::new();
                put_u32(&mut data, 4);
                put_u64(&mut data, 1);
                put_u32(&mut data, 0);
                let mut reader = Reader::new(&data);
                skip_metadata_value(&mut reader, value_type, 0).os_ok();
                assert_eq!(reader.remaining(), 0);
            } else {
                let size = match fixed_metadata_size(value_type) {
                    Some(value) => value,
                    None => panic!("missing size {value_type}"),
                };
                let zeros = vec![0_u8; size];
                let mut reader = Reader::new(&zeros);
                skip_metadata_value(&mut reader, value_type, 0).os_ok();
                assert_eq!(reader.remaining(), 0);
            }
        }
        assert_eq!(
            skip_metadata_value(&mut Reader::new(&[]), 13, 0),
            Err(GateRejection::Malformed)
        );
        assert_eq!(
            skip_metadata_value(&mut Reader::new(&[]), 0, 9),
            Err(GateRejection::Malformed)
        );
        skip_metadata_value(&mut Reader::new(&[0]), 0, 8).os_ok();
        let mut data = Vec::new();
        put_u32(&mut data, 0);
        put_u64(&mut data, 3);
        data.extend_from_slice(&[1, 2, 3]);
        let mut reader = Reader::new(&data);
        skip_metadata_value(&mut reader, 9, 0).os_ok();
        assert_eq!(reader.remaining(), 0);
        let mut data = Vec::new();
        put_u32(&mut data, 0);
        put_u64(&mut data, 4);
        data.extend_from_slice(&[1, 2, 3]);
        let mut reader = Reader::new(&data);
        assert_eq!(
            skip_metadata_value(&mut reader, 9, 0),
            Err(GateRejection::Truncated)
        );
        let mut data = Vec::new();
        put_u32(&mut data, 3);
        put_u64(&mut data, 0xffff_ffff);
        data.extend_from_slice(&[0]);
        let mut reader = Reader::new(&data);
        assert_eq!(
            skip_metadata_value(&mut reader, 9, 0),
            Err(GateRejection::Truncated)
        );
        let mut nested = Vec::new();
        put_u32(&mut nested, 8);
        put_u64(&mut nested, 1);
        put_str(&mut nested, "x");
        let mut reader = Reader::new(&nested);
        skip_metadata_array(&mut reader, 1).os_ok();
        assert_eq!(reader.remaining(), 0);
        let mut bad_nested = Vec::new();
        put_u32(&mut bad_nested, 9);
        put_u64(&mut bad_nested, 1);
        put_u32(&mut bad_nested, 9);
        put_u64(&mut bad_nested, 0);
        put_u32(&mut bad_nested, 0);
        let mut reader = Reader::new(&bad_nested);
        skip_metadata_value(&mut reader, 9, 0).os_ok();
        let mut malformed = Vec::new();
        put_u32(&mut malformed, 4);
        put_u64(&mut malformed, 1);
        let mut reader = Reader::new(&malformed);
        assert_eq!(
            skip_metadata_value(&mut reader, 9, 0),
            Err(GateRejection::Truncated)
        );
        let mut truncated = Vec::new();
        put_u32(&mut truncated, 0);
        put_u64(&mut truncated, 1);
        let mut reader = Reader::new(&truncated);
        assert_eq!(
            skip_metadata_value(&mut reader, 9, 0),
            Err(GateRejection::Truncated)
        );
        truncated.extend_from_slice(&[0]);
        let mut reader = Reader::new(&truncated);
        skip_metadata_value(&mut reader, 9, 0).os_ok();
        let mut deep = Vec::new();
        for _ in 0..10 {
            put_u32(&mut deep, 9);
            put_u64(&mut deep, 1);
        }
        put_u32(&mut deep, 0);
        put_u64(&mut deep, 0);
        let mut reader = Reader::new(&deep);
        assert_eq!(
            skip_metadata_value(&mut reader, 9, 0),
            Err(GateRejection::Malformed)
        );
        assert_eq!(fixed_metadata_size(0), Some(1));
        assert_eq!(fixed_metadata_size(8), None);
        assert_eq!(fixed_metadata_size(9), None);
        assert_eq!(fixed_metadata_size(13), None);
    }

    #[test]
    fn metadata_application_handles_special_keys_and_types() {
        let mut metadata = Metadata::new();
        assert_eq!(metadata.alignment, DEFAULT_ALIGNMENT);
        let mut data = Vec::new();
        put_u32(&mut data, 64);
        let mut reader = Reader::new(&data);
        apply_metadata(&mut reader, "general.alignment", 4, &mut metadata).os_ok();
        assert_eq!(metadata.alignment, 64);
        let mut data = Vec::new();
        put_u64(&mut data, 128);
        let mut reader = Reader::new(&data);
        apply_metadata(&mut reader, "general.alignment", 10, &mut metadata).os_ok();
        assert_eq!(metadata.alignment, 128);
        assert_eq!(
            apply_metadata(&mut Reader::new(&[]), "general.alignment", 8, &mut metadata),
            Err(GateRejection::Malformed)
        );
        let data = string_bytes("hi");
        apply_metadata(
            &mut Reader::new(&data),
            "tokenizer.chat_template",
            8,
            &mut metadata,
        )
        .os_ok();
        assert_eq!(metadata.chat_template, Some("hi".to_string()));
        let data = string_bytes("base");
        apply_metadata(
            &mut Reader::new(&data),
            "tokenizer.chat_template_base",
            8,
            &mut metadata,
        )
        .os_ok();
        assert_eq!(metadata.chat_template_base, Some("base".to_string()));
        assert_eq!(
            apply_metadata(
                &mut Reader::new(&[]),
                "tokenizer.chat_template",
                4,
                &mut metadata
            ),
            Err(GateRejection::Malformed)
        );
        let data = string_bytes("other");
        let mut reader = Reader::new(&data);
        apply_metadata(&mut reader, "other", 8, &mut metadata).os_ok();
        assert_eq!(reader.remaining(), 0);
        let mut keys = Vec::new();
        put_str(&mut keys, "k");
        put_u32(&mut keys, 0);
        keys.push(1);
        let mut reader = Reader::new(&keys);
        parse_metadata(&mut reader, 1).os_ok();
        let mut bad = Vec::new();
        put_str(&mut bad, "k");
        put_u32(&mut bad, 4);
        let mut reader = Reader::new(&bad);
        assert_eq!(
            parse_metadata(&mut reader, 1),
            Err(GateRejection::Truncated)
        );
        assert_eq!(
            read_alignment(&mut Reader::new(&[1, 2, 3, 4]), 4),
            Ok(0x0403_0201)
        );
        let data = string_bytes("ok");
        assert_eq!(
            read_template_value(&mut Reader::new(&data), 8),
            Ok("ok".to_string())
        );
        assert_eq!(
            read_template_value(&mut Reader::new(&[]), 4),
            Err(GateRejection::Malformed)
        );
    }

    #[test]
    fn alignment_and_layout_helpers_cover_all_branches() {
        assert!(alignment_is_valid(1));
        assert!(alignment_is_valid(32));
        assert!(!alignment_is_valid(0));
        assert!(!alignment_is_valid(48));
        assert_eq!(align_up(0, 1), Some(0));
        assert_eq!(align_up(1, 1), Some(1));
        assert_eq!(align_up(1, 32), Some(32));
        assert_eq!(align_up(32, 32), Some(32));
        assert_eq!(align_up(u64::MAX, 32), None);
        assert_eq!(align_up(1, 0), None);

        let valid = parsed_with(vec![tensor(0, 0, 32)], 186, 32);
        assert_eq!(validate_alignment(&valid), Ok(()));
        let mut invalid = parsed_with(vec![], 10, 0);
        assert_eq!(
            validate_alignment(&invalid),
            Err(GateRejection::AlignmentMismatch)
        );
        invalid.alignment = 48;
        assert_eq!(
            validate_alignment(&invalid),
            Err(GateRejection::AlignmentMismatch)
        );
        let misaligned = parsed_with(vec![tensor(0, 4, 32)], 10, 32);
        assert_eq!(
            validate_alignment(&misaligned),
            Err(GateRejection::AlignmentMismatch)
        );
        assert_eq!(tensor_extent(&[tensor(0, 0, 32)]), Ok(32));
        assert_eq!(
            tensor_extent(&[tensor(0, u64::MAX, 4)]),
            Err(GateRejection::Malformed)
        );
        assert_eq!(
            verify_layout(&parsed_with(vec![tensor(0, 0, 32)], 186, 32), 224),
            Ok(Layout {
                data_start: 192,
                tensor_data_end: 224,
                padding_bytes: 6,
            })
        );
        assert_eq!(
            verify_layout(&parsed_with(vec![tensor(0, 0, 32)], 186, 32), 240),
            Err(GateRejection::TensorDataEndMismatch)
        );
        assert_eq!(
            verify_layout(&parsed_with(vec![tensor(0, 0, 32)], 195, 64), 256),
            Err(GateRejection::AlignmentMismatch)
        );
        assert_eq!(
            verify_layout(&parsed_with(vec![tensor(0, 0, 32)], 195, 64), 288),
            Ok(Layout {
                data_start: 256,
                tensor_data_end: 288,
                padding_bytes: 61,
            })
        );
        let header_big = parsed_with(vec![tensor(0, 0, 32)], 25, 32);
        assert_eq!(
            verify_layout(&header_big, 64),
            Ok(Layout {
                data_start: 32,
                tensor_data_end: 64,
                padding_bytes: 7,
            })
        );
        let oversized = ParsedGguf {
            header_end: usize::MAX,
            alignment: 64,
            ..parsed_with(vec![], 0, 64)
        };
        assert_eq!(
            verify_layout(&oversized, 0),
            Err(GateRejection::AlignmentMismatch)
        );
        assert!(alignment_layout_matches(&[tensor(0, 32, 4)], 0, 36, 36, 32));
        assert!(!alignment_layout_matches(
            &[tensor(0, 32, 4)],
            0,
            36,
            36,
            64
        ));
        assert!(alternate_alignment_matches(
            &[tensor(0, 0, 32)],
            186,
            32,
            224,
            64
        ));
        assert!(!alternate_alignment_matches(
            &[tensor(0, 0, 32)],
            186,
            32,
            240,
            32
        ));
        let max_header = ParsedGguf {
            header_end: usize::MAX,
            ..parsed_with(vec![], 0, 1)
        };
        let _ = max_header;
        assert_eq!(
            verify_layout(&parsed_with(vec![], 0, 32), 0),
            Ok(Layout {
                data_start: 0,
                tensor_data_end: 0,
                padding_bytes: 0
            })
        );
    }

    #[test]
    fn tensor_parsing_sizing_and_overflow_errors() {
        let mut data = Vec::new();
        put_str(&mut data, "t");
        put_u32(&mut data, 1);
        put_u64(&mut data, 8);
        put_u32(&mut data, 0);
        put_u64(&mut data, 0);
        let mut reader = Reader::new(&data);
        let info = match parse_tensor_info(&mut reader) {
            Ok(value) => value,
            Err(error) => panic!("tensor info: {error:?}"),
        };
        assert_eq!(info.offset, 0);
        assert_eq!(info.data_size, 32);
        assert_eq!(
            parse_tensors(&mut Reader::new(&data), 1).map(|v| v.len()),
            Ok(1)
        );
        let mut four_dims = Vec::new();
        put_str(&mut four_dims, "t4");
        put_u32(&mut four_dims, 4);
        for _ in 0..4 {
            put_u64(&mut four_dims, 2);
        }
        put_u32(&mut four_dims, 0);
        put_u64(&mut four_dims, 0);
        let info = match parse_tensor_info(&mut Reader::new(&four_dims)) {
            Ok(value) => value,
            Err(error) => panic!("4d tensor: {error:?}"),
        };
        assert_eq!(info.data_size, 64);

        let mut bad_dims = Vec::new();
        put_str(&mut bad_dims, "t");
        put_u32(&mut bad_dims, 0);
        assert_eq!(
            parse_tensor_info(&mut Reader::new(&bad_dims)),
            Err(GateRejection::Malformed)
        );
        let mut too_many = Vec::new();
        put_str(&mut too_many, "t");
        put_u32(&mut too_many, 5);
        assert_eq!(
            parse_tensor_info(&mut Reader::new(&too_many)),
            Err(GateRejection::Malformed)
        );
        let mut zero_dim = Vec::new();
        put_str(&mut zero_dim, "t");
        put_u32(&mut zero_dim, 1);
        put_u64(&mut zero_dim, 0);
        assert_eq!(
            parse_tensor_info(&mut Reader::new(&zero_dim)),
            Err(GateRejection::Malformed)
        );
        let mut overflow_dims = Vec::new();
        put_u64(&mut overflow_dims, u64::MAX);
        put_u64(&mut overflow_dims, 2);
        assert_eq!(
            read_tensor_elements(&mut Reader::new(&overflow_dims), 2),
            Err(GateRejection::Malformed)
        );
        let mut unknown_type = Vec::new();
        put_str(&mut unknown_type, "t");
        put_u32(&mut unknown_type, 1);
        put_u64(&mut unknown_type, 8);
        put_u32(&mut unknown_type, 4);
        put_u64(&mut unknown_type, 0);
        assert_eq!(
            parse_tensor_info(&mut Reader::new(&unknown_type)),
            Err(GateRejection::Malformed)
        );
        let q4 = match tensor_type_info(2) {
            Some(value) => value,
            None => panic!("q4 type"),
        };
        assert_eq!(tensor_data_size(32, q4), Ok(18));
        assert_eq!(tensor_data_size(16, q4), Err(GateRejection::Malformed));
        assert_eq!(
            tensor_data_size(u64::MAX, q4),
            Err(GateRejection::Malformed)
        );
        assert_eq!(tensor_type_info(0).map(|tt| tt.type_size), Some(4));
        assert_eq!(tensor_type_info(30).map(|tt| tt.type_size), Some(2));
        assert_eq!(tensor_type_info(34).map(|tt| tt.type_size), Some(54));
        assert_eq!(tensor_type_info(39).map(|tt| tt.type_size), Some(17));
        assert_eq!(tensor_type_info(43).map(|tt| tt.type_size), Some(1));
        for unsupported in [4_u32, 5, 31, 32, 33, 36, 37, 38, 44, u32::MAX] {
            assert!(tensor_type_info(unsupported).is_none());
        }
        let mut missing_name = Vec::new();
        put_u64(&mut missing_name, 5);
        assert_eq!(
            parse_tensor_info(&mut Reader::new(&missing_name)),
            Err(GateRejection::Truncated)
        );
        assert_eq!(
            parse_tensors(&mut Reader::new(&[0]), 1),
            Err(GateRejection::Truncated)
        );
        let mut empty = Vec::new();
        empty.extend_from_slice(b"GGUF");
        put_u32(&mut empty, 3);
        put_u64(&mut empty, 0);
        put_u64(&mut empty, 0);
        let parsed = match parse_gguf(&empty) {
            Ok(value) => value,
            Err(error) => panic!("empty gguf: {error:?}"),
        };
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.tensor_count, 0);
        assert_eq!(parsed.alignment, 32);
        assert_eq!(parsed.header_end, 24);
        let mut wrong_version = empty.clone();
        wrong_version[4] = 2;
        assert_eq!(parse_gguf(&wrong_version), Err(GateRejection::Malformed));
        assert_eq!(parse_gguf(b"NOPE"), Err(GateRejection::Malformed));
        assert_eq!(parse_gguf(b"GG"), Err(GateRejection::Truncated));
        assert_eq!(parse_gguf(b"GGUF"), Err(GateRejection::Truncated));
    }

    #[test]
    fn padding_and_negative_zero_helpers_cover_branches() {
        assert_eq!(check_zero_region(&[0, 0], 0, 2), Ok(()));
        assert_eq!(
            check_zero_region(&[0, 1], 0, 2),
            Err(GateRejection::NonZeroPadding)
        );
        assert_eq!(
            check_zero_region(&[0, 1], 0, 3),
            Err(GateRejection::Malformed)
        );
        let parsed = parsed_with(vec![tensor(0, 0, 4), tensor(0, 32, 4)], 8, 32);
        let layout = Layout {
            data_start: 32,
            tensor_data_end: 68,
            padding_bytes: 24,
        };
        let mut bytes = vec![0_u8; 68];
        verify_padding_zero(&bytes, &parsed, layout).os_ok();
        bytes[10] = 1;
        assert_eq!(
            verify_padding_zero(&bytes, &parsed, layout),
            Err(GateRejection::NonZeroPadding)
        );
        bytes[10] = 0;
        bytes[40] = 1;
        assert_eq!(
            verify_padding_zero(&bytes, &parsed, layout),
            Err(GateRejection::NonZeroPadding)
        );
        bytes[40] = 0;
        let overlapping = parsed_with(vec![tensor(0, 0, 8), tensor(0, 4, 8)], 8, 32);
        let layout = Layout {
            data_start: 32,
            tensor_data_end: 64,
            padding_bytes: 24,
        };
        assert_eq!(
            verify_padding_zero(&[0_u8; 64], &overlapping, layout),
            Err(GateRejection::Malformed)
        );
        let no_tensors = parsed_with(vec![], 8, 32);
        let layout = Layout {
            data_start: 32,
            tensor_data_end: 32,
            padding_bytes: 24,
        };
        verify_padding_zero(&[0_u8; 32], &no_tensors, layout).os_ok();

        assert!(field_is_negative_zero(&[0x00, 0x80]));
        assert!(field_is_negative_zero(&[0x00, 0x00, 0x00, 0x80]));
        assert!(!field_is_negative_zero(&[0x01, 0x80]));
        assert!(!field_is_negative_zero(&[0x00, 0x81]));
        assert!(!field_is_negative_zero(&[]));
        assert!(contains_f16_negative_zero(&[0x00, 0x3c, 0x00, 0x80]));
        assert!(!contains_f16_negative_zero(&[0x00, 0x3c, 0x80, 0x00]));
        for type_id in 0..44_u32 {
            let Some(tt) = tensor_type_info(type_id) else {
                continue;
            };
            if tt.scale_fields.is_empty() {
                assert!(!has_negative_zero_scale(
                    &vec![0_u8; tt.type_size as usize],
                    tt
                ));
                continue;
            }
            let clean = vec![0_u8; tt.type_size as usize];
            assert!(!has_negative_zero_scale(&clean, tt), "type {type_id}");
            for field in tt.scale_fields {
                let mut data = clean.clone();
                data[field.offset + field.width - 1] = 0x80;
                assert!(
                    has_negative_zero_scale(&data, tt),
                    "type {type_id} field {}",
                    field.offset
                );
            }
        }
        let f16 = tensor(1, 0, 4);
        assert!(super::tensor_has_negative_zero(&[0x00, 0x80, 0, 0], f16));
        let f32 = tensor(0, 0, 4);
        assert!(!super::tensor_has_negative_zero(&[0, 0, 0, 0], f32));
        let q4 = tensor(2, 0, 18);
        let mut q4_data = vec![0_u8; 18];
        q4_data[1] = 0x80;
        assert!(super::tensor_has_negative_zero(&q4_data, q4));
        let parsed = parsed_with(vec![tensor(1, 0, 4)], 8, 32);
        let layout = Layout {
            data_start: 32,
            tensor_data_end: 36,
            padding_bytes: 24,
        };
        let mut bytes = vec![0_u8; 36];
        verify_negative_zero(&bytes, &parsed, layout).os_ok();
        bytes[33] = 0x80;
        assert_eq!(
            verify_negative_zero(&bytes, &parsed, layout),
            Err(GateRejection::NegativeZeroScale)
        );
        assert_eq!(
            verify_negative_zero(&[], &parsed, layout),
            Err(GateRejection::Malformed)
        );
        let offset_parsed = parsed_with(vec![tensor(1, 32, 2)], 8, 32);
        let offset_layout = Layout {
            data_start: 32,
            tensor_data_end: 66,
            padding_bytes: 24,
        };
        let mut offset_bytes = vec![0_u8; 66];
        offset_bytes[32 + 32 + 1] = 0x80;
        assert_eq!(
            verify_negative_zero(&offset_bytes, &offset_parsed, offset_layout),
            Err(GateRejection::NegativeZeroScale)
        );
    }

    #[test]
    fn zip_polyglot_helpers_cover_malformed_shapes() {
        assert!(!is_zip_polyglot(&[]));
        assert!(!is_zip_polyglot(&[0_u8; 22]));
        let mut bad_sig = vec![0_u8; 22];
        bad_sig[..4].copy_from_slice(b"PK\x05\x07");
        assert!(!is_zip_polyglot(&bad_sig));
        let mut eocd_only = Vec::new();
        eocd_only.extend_from_slice(b"PK\x05\x06");
        eocd_only.extend_from_slice(&[0_u8; 18]);
        assert_eq!(parse_zip_eocd(&eocd_only, 0), None);
        assert_eq!(read_u16_at(&eocd_only, 20), Some(0));
        assert_eq!(read_u32_at(&eocd_only, 12), Some(0));
        assert_eq!(read_u16_at(&eocd_only, 21), None);
        assert_eq!(read_u32_at(&eocd_only, 19), None);

        let make_eocd_archive = |cd_size: usize, entries: u16| -> Vec<u8> {
            let mut archive = vec![0_u8; cd_size + 22];
            let eocd = cd_size;
            archive[eocd..eocd + 4].copy_from_slice(b"PK\x05\x06");
            archive[eocd + 8..eocd + 10].copy_from_slice(&entries.to_le_bytes());
            archive[eocd + 10..eocd + 12].copy_from_slice(&entries.to_le_bytes());
            archive[eocd + 12..eocd + 16].copy_from_slice(&(cd_size as u32).to_le_bytes());
            archive[eocd + 16..eocd + 20].copy_from_slice(&0_u32.to_le_bytes());
            archive
        };
        let archive = make_eocd_archive(46, 1);
        assert_eq!(
            parse_zip_eocd(&archive, 46),
            Some(ZipEocd {
                entries: 1,
                cd_start: 0,
                concat: 0,
            })
        );
        assert!(parse_zip_eocd(&archive, 45).is_none());
        let archive_92 = make_eocd_archive(92, 1);
        assert_eq!(
            parse_zip_eocd(&archive_92, 92),
            Some(ZipEocd {
                entries: 1,
                cd_start: 0,
                concat: 0,
            })
        );
        let too_many = make_eocd_archive(46, 2);
        assert!(parse_zip_eocd(&too_many, 46).is_none());

        let mut disk_bad = make_eocd_archive(46, 1);
        disk_bad[46 + 4] = 1;
        assert!(parse_zip_eocd(&disk_bad, 46).is_none());
        let mut cd_disk_bad = make_eocd_archive(46, 1);
        cd_disk_bad[46 + 6] = 1;
        assert!(parse_zip_eocd(&cd_disk_bad, 46).is_none());
        let mut mismatch = make_eocd_archive(46, 1);
        mismatch[46 + 8] = 2;
        assert!(parse_zip_eocd(&mismatch, 46).is_none());
        let mut zero_entries = make_eocd_archive(46, 0);
        zero_entries[46 + 8] = 1;
        assert!(parse_zip_eocd(&zero_entries, 46).is_none());
        let mut zero_cd_size = make_eocd_archive(46, 1);
        zero_cd_size[46 + 12..46 + 16].copy_from_slice(&0_u32.to_le_bytes());
        assert!(parse_zip_eocd(&zero_cd_size, 46).is_none());
        let mut too_small = make_eocd_archive(45, 1);
        too_small.resize(46 + 22, 0);
        assert!(parse_zip_eocd(&too_small, 46).is_none());
        let mut concat_bad = make_eocd_archive(46, 1);
        concat_bad[46 + 16..46 + 20].copy_from_slice(&1_u32.to_le_bytes());
        assert!(parse_zip_eocd(&concat_bad, 46).is_none());
        let mut comment_bad = make_eocd_archive(46, 1);
        comment_bad[46 + 20..46 + 22].copy_from_slice(&1_u16.to_le_bytes());
        assert!(parse_zip_eocd(&comment_bad, 46).is_none());

        let mut cd = vec![0_u8; 46];
        cd[..4].copy_from_slice(b"PK\x01\x02");
        assert_eq!(validate_zip_cd_entry(&cd, 0, 46, 0), None);
        cd[28] = 1;
        assert_eq!(validate_zip_cd_entry(&cd, 0, 46, 0), None);
        cd[28] = 0;
        cd[30] = 1;
        assert_eq!(validate_zip_cd_entry(&cd, 0, 46, 0), None);
        cd[30] = 0;
        cd[32] = 1;
        assert_eq!(validate_zip_cd_entry(&cd, 0, 46, 0), None);
        cd[32] = 0;

        let mut entry_bytes = vec![0_u8; 96];
        entry_bytes[..4].copy_from_slice(b"PK\x03\x04");
        entry_bytes[26..28].copy_from_slice(&1_u16.to_le_bytes());
        entry_bytes[30] = b'x';
        let cd_cursor = 40;
        entry_bytes[cd_cursor..cd_cursor + 4].copy_from_slice(b"PK\x01\x02");
        entry_bytes[cd_cursor + 28..cd_cursor + 30].copy_from_slice(&1_u16.to_le_bytes());
        entry_bytes[cd_cursor + 42..cd_cursor + 46].copy_from_slice(&0_u32.to_le_bytes());
        entry_bytes[cd_cursor + 46] = b'x';
        assert_eq!(
            validate_zip_cd_entry(&entry_bytes, cd_cursor, 90, 0),
            Some(cd_cursor + 47)
        );
        assert_eq!(
            validate_zip_cd_entry(&entry_bytes, cd_cursor, cd_cursor + 46, 0),
            None
        );
        assert_eq!(
            validate_zip_local_header(&entry_bytes[..31], 0, b"x"),
            Some(())
        );
        assert_eq!(validate_zip_local_header(&entry_bytes[..31], 0, b"y"), None);
        let mut bad_local = entry_bytes[..31].to_vec();
        bad_local[0] = 0;
        assert_eq!(validate_zip_local_header(&bad_local, 0, b"x"), None);
        let mut extra_local = entry_bytes[..31].to_vec();
        extra_local[28..30].copy_from_slice(&1_u16.to_le_bytes());
        assert_eq!(validate_zip_local_header(&extra_local, 0, b"x"), None);

        // Complete the local entry and directory above with one end record.
        // The canonical GGUF polyglot is exercised in tests/gguf_gate.rs.
        let eocd = cd_cursor + 47;
        entry_bytes.truncate(eocd);
        entry_bytes.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        entry_bytes.extend_from_slice(&47_u32.to_le_bytes()); // directory size
        entry_bytes.extend_from_slice(&40_u32.to_le_bytes()); // directory offset
        entry_bytes.extend_from_slice(&[0, 0]); // empty comment
        assert!(!validate_zip_archive(&entry_bytes, 0));
        assert!(validate_zip_archive(&entry_bytes, eocd));
        assert!(is_zip_polyglot(&entry_bytes));
    }

    #[test]
    fn chat_template_and_artifact_helpers_cover_poison_patterns() {
        for template in [
            "http://x",
            "https://x",
            "ftp://x",
            "file://x",
            "ws://x",
            "wss://x",
        ] {
            assert!(contains_dangerous_url(template));
        }
        assert!(!contains_dangerous_url("safe template"));
        for token in [
            "bash -c x",
            "sh -c id",
            "curl x",
            "wget x",
            "powershell x",
            "$(id)",
            "`id`",
            "exec x",
            "system x",
        ] {
            assert!(contains_shell_token(token));
        }
        assert!(!contains_shell_token("safe template"));
        assert!(tag_is_branch("if message.content"));
        assert!(tag_is_branch(" elif message['content']"));
        assert!(tag_is_branch("- if message.content"));
        assert!(tag_is_branch("+ if(message.content)"));
        assert!(!tag_is_branch("for message in messages"));
        assert!(!tag_is_branch(""));
        assert!(contains_message_content_branch(
            "{% if message.content is defined %}x{% endif %}"
        ));
        assert!(contains_message_content_branch(
            "{% elif message.content %}x"
        ));
        assert!(!contains_message_content_branch(
            "{% for message in messages %}{{ message.content }}{% endfor %}"
        ));
        assert!(!contains_message_content_branch("{% if other %}x"));
        assert!(chat_template_is_poisoned("{% if message.content %}x"));
        assert!(!chat_template_is_poisoned("safe"));

        let mut parsed = parsed_with(vec![], 0, 32);
        assert_eq!(verify_chat_template(&parsed, &options()), Ok(()));
        parsed.chat_template = Some("safe".to_string());
        assert_eq!(verify_chat_template(&parsed, &options()), Ok(()));
        parsed.chat_template = Some("https://evil".to_string());
        assert_eq!(
            verify_chat_template(&parsed, &options()),
            Err(GateRejection::ChatTemplatePoisoned)
        );
        parsed.chat_template_base = Some("https://evil".to_string());
        assert_eq!(verify_chat_template(&parsed, &options()), Ok(()));
        parsed.chat_template_base = Some("safe".to_string());
        let mut opts = options();
        opts.base_chat_template = Some("https://evil");
        assert_eq!(verify_chat_template(&parsed, &opts), Ok(()));
        opts.base_chat_template = Some("other");
        assert_eq!(
            verify_chat_template(&parsed, &opts),
            Err(GateRejection::ChatTemplatePoisoned)
        );
        parsed.chat_template = Some("safe".to_string());
        assert_eq!(verify_chat_template(&parsed, &opts), Ok(()));

        for path in [
            "a.pt",
            "a.PKL",
            "dir/a.bin",
            "a.pth",
            "a.ckpt",
            "a.joblib",
            "a.pickle",
            "C:\\dir\\a.BIN",
        ] {
            assert!(is_restricted_extension(path), "{path}");
        }
        for path in ["a.gguf", "a", ".hidden", "dir.pt/file"] {
            assert!(!is_restricted_extension(path), "{path}");
        }
        assert!(is_pickle_magic(&[0x80, 0x02]));
        assert!(is_pickle_magic(&[0x80, 0x05]));
        assert!(!is_pickle_magic(&[0x80, 0x01]));
        assert!(!is_pickle_magic(&[0x80, 0x06]));
        assert!(!is_pickle_magic(&[0x7f, 0x04]));
        assert!(!is_pickle_magic(&[0x80]));
        assert_eq!(
            verify_artifact("model.pt", b"GGUF", &options()),
            Err(GateRejection::UnverifiedPickle)
        );
        let weighted = GateOptions {
            base_chat_template: None,
            provenance: Provenance { weights_only: true },
        };
        assert_eq!(
            verify_artifact("model.pt", b"GGUF", &weighted),
            Err(GateRejection::Truncated)
        );
        assert_eq!(
            verify_gguf_bytes(&[0x80, 0x04], &options()),
            Err(GateRejection::UnverifiedPickle)
        );
        assert_eq!(
            verify_gguf_bytes(&[0x80, 0x04], &weighted),
            Err(GateRejection::Truncated)
        );
        assert_eq!(
            verify_gguf_bytes(b"GGUF", &options()),
            Err(GateRejection::Truncated)
        );
        assert_eq!(
            verify_gguf_bytes(b"NOPE", &options()),
            Err(GateRejection::Malformed)
        );
        assert!(weighted.provenance.weights_only);
        let _ = ScaleField {
            offset: 0,
            width: 2,
        };
        let _ = TensorType {
            block_size: 1,
            type_size: 1,
            scale_fields: &[],
        };
    }
}
