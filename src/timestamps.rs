//! UTC timestamp compatibility for persisted RFC 3339 strings.
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// Preserve the historical UTC offset and 0/3/6/9 fractional digit format.
pub trait TimestampExt {
    fn to_rfc3339(self) -> String;
}

impl TimestampExt for OffsetDateTime {
    fn to_rfc3339(self) -> String {
        let utc = self.to_offset(UtcOffset::UTC);
        let base = utc
            .format(&time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second]"
            ))
            .expect("representable UTC timestamp");
        let nanos = utc.nanosecond();
        let fraction = if nanos == 0 {
            String::new()
        } else if nanos.is_multiple_of(1_000_000) {
            format!(".{:03}", nanos / 1_000_000)
        } else if nanos.is_multiple_of(1_000) {
            format!(".{:06}", nanos / 1_000)
        } else {
            format!(".{nanos:09}")
        };
        format!("{base}{fraction}+00:00")
    }
}

/// DNS timestamps historically use a Z suffix in JSON.
pub mod serde_utc {
    use super::*;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &OffsetDateTime,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let value = value.to_rfc3339();
        let utc = value.strip_suffix("+00:00").expect("UTC suffix");
        serializer.serialize_str(&format!("{utc}Z"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OffsetDateTime, D::Error> {
        let value = String::deserialize(deserializer)?;
        OffsetDateTime::parse(&value, &Rfc3339)
            .map(|value| value.to_offset(UtcOffset::UTC))
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn persisted_precision_and_offset_are_compatible() {
        let base = datetime!(2026-10-01 12:00 UTC);
        for (nanos, expected) in [
            (0, "2026-10-01T12:00:00+00:00"),
            (123_000_000, "2026-10-01T12:00:00.123+00:00"),
            (123_456_000, "2026-10-01T12:00:00.123456+00:00"),
            (123_456_789, "2026-10-01T12:00:00.123456789+00:00"),
        ] {
            let timestamp = base.replace_nanosecond(nanos).unwrap();
            assert_eq!(timestamp.to_rfc3339(), expected);
            assert_eq!(
                OffsetDateTime::parse(expected, &Rfc3339).unwrap(),
                timestamp
            );
        }
    }

    #[test]
    fn dns_json_accepts_offsets_and_preserves_z_suffix() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Record {
            #[serde(with = "serde_utc")]
            timestamp: OffsetDateTime,
        }
        let record: Record =
            serde_json::from_str(r#"{"timestamp":"2026-10-01T14:00:00.123+02:00"}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&record).unwrap(),
            r#"{"timestamp":"2026-10-01T12:00:00.123Z"}"#
        );
    }
}
