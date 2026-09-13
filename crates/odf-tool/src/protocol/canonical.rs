use super::{ProtocolCode, ProtocolFailure, sha256_hex};
use odf_core::canonical_finite_number;
use serde_json::Value;

/// RFC 8785 canonical JSON: the protocol's keys are fixed by the ASCII
/// public schema, and numbers use the full I-JSON finite-f64 domain.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, ProtocolFailure> {
    let mut output = Vec::new();
    write_value(value, &mut output)?;
    Ok(output)
}

pub fn canonical_sha256(value: &Value) -> Result<String, ProtocolFailure> {
    Ok(sha256_hex(&canonical_json(value)?))
}

fn write_value(value: &Value, output: &mut Vec<u8>) -> Result<(), ProtocolFailure> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Number(number) => output.extend_from_slice(
            canonical_finite_number(&number.to_string())
                .map_err(|_| canonical_failure())?
                .as_bytes(),
        ),
        Value::String(value) => {
            let encoded = serde_json::to_string(value).map_err(|_| canonical_failure())?;
            output.extend_from_slice(encoded.as_bytes());
        }
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_value(value, output)?;
            }
            output.push(b']');
        }
        Value::Object(values) => {
            output.push(b'{');
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                let encoded = serde_json::to_string(key).map_err(|_| canonical_failure())?;
                output.extend_from_slice(encoded.as_bytes());
                output.push(b':');
                write_value(&values[key], output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn canonical_failure() -> ProtocolFailure {
    ProtocolFailure::new(
        ProtocolCode::ToolInternalFailure,
        "The tool could not produce a trustworthy response",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn protocol_apply_canonical_json_sorts_keys_deterministically_for_utf8_and_integers() {
        let value = json!({"z": [true, 2, null], "a": "臺灣", "escaped": "a\nb"});
        assert_eq!(
            canonical_json(&value).unwrap(),
            "{\"a\":\"臺灣\",\"escaped\":\"a\\nb\",\"z\":[true,2,null]}".as_bytes()
        );
    }

    #[test]
    fn protocol_apply_canonical_json_follows_rfc8785_for_finite_floats() {
        let value: Value =
            serde_json::from_str(r#"{"a":1e21,"b":1e20,"c":1e-6,"d":1e-7,"e":4.50}"#).unwrap();
        assert_eq!(
            canonical_json(&value).unwrap(),
            br#"{"a":1e+21,"b":100000000000000000000,"c":0.000001,"d":1e-7,"e":4.5}"#
        );
    }
}
