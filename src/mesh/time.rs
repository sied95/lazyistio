//! Times as text and back (pure). Everything is UTC, in unix seconds.

/// `3d 4h`, `21h`, `12min`: a duration at a glance.
pub fn span(seconds: i64) -> String {
    let minutes = seconds.abs() / 60;
    let (hours, days) = (minutes / 60, minutes / 1440);
    match (days, hours) {
        (0, 0) => format!("{minutes}min"),
        (0, _) => format!("{hours}h"),
        (1..=9, _) if hours % 24 > 0 => format!("{days}d {}h", hours % 24),
        _ => format!("{days}d"),
    }
}

/// `2026-12-24 20:37` (UTC).
pub fn date(unix: i64) -> String {
    let (days, seconds) = (unix.div_euclid(86_400), unix.rem_euclid(86_400));
    // Civil date from days, by eras of 400 years starting in March.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60
    )
}

/// `2026-12-24T20:37:45.113Z`, without the fraction. Other offsets are not
/// written by Envoy or Istio, and give `None`.
pub fn parse(text: &str) -> Option<i64> {
    let (day, clock) = text.strip_suffix('Z')?.split_once('T')?;
    let numbers = |s: &str, by: char| -> Option<[i64; 3]> {
        let parts: Option<Vec<i64>> = s.split(by).map(|p| p.parse().ok()).collect();
        parts?.try_into().ok()
    };
    let [year, month, day] = numbers(day, '-')?;
    let [hour, minute, second] = numbers(clock.split('.').next()?, ':')?;
    if !(1..=12).contains(&month) {
        return None;
    }
    // Inverse of `date`: years start in March, so leap days come last.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_spans() {
        assert_eq!(date(1_798_231_065), "2026-12-25 20:37");
        assert_eq!(date(951_782_400), "2000-02-29 00:00");
        assert_eq!(date(0), "1970-01-01 00:00");
        assert_eq!(
            [90, 7200, 100_000, 86_400 * 3, 86_400 * 400].map(span),
            ["1min", "2h", "1d 3h", "3d", "400d"]
        );
    }

    #[test]
    fn parsing_is_the_inverse() {
        assert_eq!(parse("2026-12-25T20:37:45Z"), Some(1_798_231_065));
        assert_eq!(parse("2000-02-29T00:00:00.999Z"), Some(951_782_400));
        for text in [
            "",
            "2026-12-25",
            "2026-13-01T00:00:00Z",
            "2026-12-25T20:37Z",
            "2026-12-25T20:37:45+01:00",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
        for unix in [0, 951_868_799, 1_709_251_199, 4_102_444_800] {
            let text = date(unix).replace(' ', "T") + ":00Z";
            assert_eq!(parse(&text), Some(unix - unix % 60));
        }
    }
}
