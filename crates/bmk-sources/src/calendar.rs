//! Dates of the Gregorian calendar as days since the Unix epoch, both ways, by H. Hinnant's
//! algorithms (`days_from_civil`, `civil_from_days`): the year is counted from March, so that the
//! leap day ends it, in eras of 400 years. For the dates of HTTP and of wallet birthdays.

/// Seconds in a minute, an hour and a day.
pub(crate) const SECONDS_PER_MINUTE: u64 = 60;
pub(crate) const SECONDS_PER_HOUR: u64 = 3_600;
pub(crate) const SECONDS_PER_DAY: u64 = 86_400;
/// Days in an era of 400 Gregorian years.
const DAYS_PER_ERA: u64 = 146_097;
/// Days from 0000-03-01 to 1970-01-01.
const DAYS_TO_UNIX_EPOCH: u64 = 719_468;
/// Years in an era.
const YEARS_PER_ERA: u64 = 400;
/// Months from March to December, the two others counted at the end of the year.
const MONTHS_FROM_MARCH_TO_DECEMBER: u64 = 10;

/// Days since 1970-01-01 of a date; `None` before it.
pub(crate) fn days_since_unix_epoch(year: u64, month: u64, day: u64) -> Option<u64> {
    let is_january_or_february = month <= 2;
    let march_year = if is_january_or_february { year.checked_sub(1)? } else { year };
    let month_from_march = if is_january_or_february { month + 9 } else { month - 3 };
    let era = march_year / YEARS_PER_ERA;
    let year_of_era = march_year % YEARS_PER_ERA;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * DAYS_PER_ERA + day_of_era).checked_sub(DAYS_TO_UNIX_EPOCH)
}

/// The year, month and day of `days` since 1970-01-01.
pub(crate) fn date_of_days(days: u64) -> (u64, u64, u64) {
    let days_since_march_zero = days + DAYS_TO_UNIX_EPOCH;
    let era = days_since_march_zero / DAYS_PER_ERA;
    let day_of_era = days_since_march_zero - era * DAYS_PER_ERA;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month =
        if month_from_march < MONTHS_FROM_MARCH_TO_DECEMBER { month_from_march + 3 } else { month_from_march - 9 };
    let year = year_of_era + era * YEARS_PER_ERA + u64::from(month <= 2);
    (year, month, day)
}
