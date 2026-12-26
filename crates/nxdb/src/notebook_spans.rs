// =============================================================================
// File: crates/nxdb/src/notebook_spans.rs
// Purpose: The exact half of the notebook's source check (src/notebook.rs, NXDB-54): which numbers, names with digits,
//          `code` and "quoted text" a sentence holds ([`spans`]), and whether a passage holds one of them
//          ([`Passage::holds`]). A sentence gets a source only from a passage that holds all of them.
// Inputs:  a sentence of a model's answer (untrusted) and the text of a shown passage (it may come from an untrusted
//          document). Outputs: yes or no; nothing is changed or written.
// How:     one rule: both texts are cut into the same kind of values, and a value of the sentence must be EQUAL to a value
//          of the passage. Nothing is searched inside a longer number or name, so "8" is never found in "1.8", "5" never
//          in "1e-5" and "AES-256" never supports "SHA-256".
//            1. [`canonical`] writes the characters in one way (digits, minus signs, thousands groups, fractions).
//            2. [`tokens`] cuts the text at white space, brackets and other marks.
//            3. [`values`] reads each token with a digit in it as an amount (number, unit), a date or a name, and "per
//               month" or "a day" as a rate.
//          `code` and quotations are compared as text, with a strict rule for what may stand beside them.
// Security controls:
//   - A citation says that the source holds this exact value (OWASP LLM09). When in doubt a value is NOT held and the
//     sentence is shown as "not found in your sources"; wrong values must not get a source.
//   - Every step is one pass over the text, with a bounded look at the neighbours; a sentence's length is capped by the
//     caller (CWE-400). Work on characters, never on byte positions inside one (CWE-135).
// Dependencies: std only.
// =============================================================================

use std::collections::{HashMap, HashSet};

/// The units that are compared as part of an amount: (one spelling, forms in which upper and lower case count, forms in
/// which they do not). Case counts only where two units differ by it ("mW" and "MW", "Mb" and "MB").
///
/// A word that is not in the list ("5 pumps") is an ordinary word of the sentence.
const UNITS: &[(&str, &[&str], &[&str])] = &[
    ("bit", &[], &["bit", "bits"]),
    ("B", &["B"], &["byte", "bytes"]),
    ("KB", &["KB", "kB", "kb", "KBs"], &["kilobyte", "kilobytes"]),
    ("MB", &["MB", "mb", "MBs"], &["megabyte", "megabytes"]),
    ("GB", &["GB", "gb", "GBs"], &["gigabyte", "gigabytes"]),
    ("TB", &["TB", "tb", "TBs"], &["terabyte", "terabytes"]),
    ("PB", &["PB"], &["petabyte", "petabytes"]),
    ("EB", &["EB"], &["exabyte", "exabytes"]),
    ("ZB", &["ZB"], &["zettabyte", "zettabytes"]),
    ("Kb", &["Kb"], &["kbit", "kilobit", "kilobits"]),
    ("Mb", &["Mb"], &["mbit", "megabit", "megabits"]),
    ("Gb", &["Gb"], &["gbit", "gigabit", "gigabits"]),
    ("Kb/s", &["Kbps", "kbps"], &[]),
    ("Mb/s", &["Mbps", "mbps"], &[]),
    ("Gb/s", &["Gbps", "gbps"], &[]),
    ("MB/s", &["MBps"], &[]),
    ("GB/s", &["GBps"], &[]),
    ("KiB", &[], &["kib", "kibibyte", "kibibytes"]),
    ("MiB", &[], &["mib", "mebibyte", "mebibytes"]),
    ("GiB", &[], &["gib", "gibibyte", "gibibytes"]),
    ("TiB", &[], &["tib", "tebibyte", "tebibytes"]),
    ("ns", &["ns"], &["nanosecond", "nanoseconds"]),
    ("\u{b5}s", &["\u{b5}s", "us"], &["microsecond", "microseconds"]),
    ("ms", &["ms"], &["millisecond", "milliseconds", "msec"]),
    // Units of time also in German, French and Spanish: a wrong one changes the statement as much as a wrong number.
    (
        "s",
        &["s"],
        &[
            "sec", "secs", "second", "seconds", "sekunde", "sekunden", "seconde", "secondes", "segundo", "segundos",
        ],
    ),
    (
        "min",
        &[],
        &["min", "mins", "minute", "minutes", "minuten", "minuto", "minutos"],
    ),
    (
        "h",
        &["h"],
        &[
            "hr", "hrs", "hour", "hours", "stunde", "stunden", "heure", "heures", "hora", "horas",
        ],
    ),
    (
        "day",
        &["d", "Tag"],
        &["day", "days", "tage", "tagen", "jour", "jours", "d\u{ed}a", "d\u{ed}as"],
    ),
    (
        "week",
        &[],
        &[
            "week", "weeks", "woche", "wochen", "semaine", "semaines", "semana", "semanas",
        ],
    ),
    (
        "month",
        &[],
        &["month", "months", "monat", "monate", "monaten", "mois", "mes", "meses"],
    ),
    (
        "year",
        &[],
        &[
            "year",
            "years",
            "yr",
            "yrs",
            "jahr",
            "jahre",
            "jahren",
            "ans",
            "ann\u{e9}e",
            "ann\u{e9}es",
            "a\u{f1}o",
            "a\u{f1}os",
        ],
    ),
    ("am", &[], &["am", "a.m"]),
    ("pm", &[], &["pm", "p.m"]),
    ("nm", &["nm"], &["nanometre", "nanometres", "nanometer", "nanometers"]),
    (
        "\u{b5}m",
        &["\u{b5}m", "um"],
        &[
            "micrometre",
            "micrometres",
            "micrometer",
            "micrometers",
            "micron",
            "microns",
        ],
    ),
    (
        "mm",
        &["mm"],
        &["millimetre", "millimetres", "millimeter", "millimeters"],
    ),
    (
        "cm",
        &[],
        &["cm", "centimetre", "centimetres", "centimeter", "centimeters"],
    ),
    ("m", &["m"], &["metre", "metres", "meter", "meters"]),
    ("km", &[], &["km", "kilometre", "kilometres", "kilometer", "kilometers"]),
    ("km/h", &[], &["kmh", "kph"]),
    ("mph", &[], &["mph"]),
    ("in", &["\u{2033}"], &["inch", "inches"]),
    ("ft", &["\u{2032}"], &["ft", "foot", "feet"]),
    ("yd", &[], &["yard", "yards"]),
    ("mi", &[], &["mile", "miles"]),
    ("m^2", &["m2", "sqm"], &[]),
    ("m^3", &["m3"], &[]),
    ("cm^2", &["cm2"], &[]),
    ("cm^3", &["cm3"], &[]),
    ("mm^2", &["mm2"], &[]),
    ("ha", &["ha"], &["hectare", "hectares"]),
    ("acre", &[], &["acre", "acres"]),
    ("mol", &["mol"], &["mole", "moles"]),
    ("mmol", &["mmol"], &["millimole", "millimoles"]),
    ("\u{b5}mol", &["\u{b5}mol", "umol"], &["micromole", "micromoles"]),
    ("nmol", &["nmol"], &["nanomole", "nanomoles"]),
    ("\u{b5}g", &["\u{b5}g", "ug"], &["microgram", "micrograms", "mcg"]),
    ("mg", &["mg", "MG"], &["milligram", "milligrams"]),
    ("g", &["g"], &["gram", "grams"]),
    ("kg", &[], &["kg", "kgs", "kilogram", "kilograms", "kilo", "kilos"]),
    ("t", &["t"], &["tonne", "tonnes"]),
    ("ton", &[], &["ton", "tons"]),
    ("lb", &[], &["lb", "lbs", "pound", "pounds"]),
    ("oz", &[], &["oz", "ounce", "ounces"]),
    (
        "ml",
        &["ml", "mL"],
        &["millilitre", "millilitres", "milliliter", "milliliters"],
    ),
    ("l", &["l", "L"], &["litre", "litres", "liter", "liters"]),
    ("gal", &[], &["gal", "gallon", "gallons"]),
    ("Hz", &[], &["hz", "hertz"]),
    ("kHz", &[], &["khz", "kilohertz"]),
    ("MHz", &["MHz", "Mhz", "MHZ", "mhz"], &["megahertz"]),
    ("GHz", &[], &["ghz", "gigahertz"]),
    ("mW", &["mW", "mw"], &["milliwatt", "milliwatts"]),
    ("W", &["W"], &["watt", "watts"]),
    ("kW", &["kW", "KW", "kw"], &["kilowatt", "kilowatts"]),
    ("MW", &["MW"], &["megawatt", "megawatts"]),
    ("GW", &["GW"], &["gigawatt", "gigawatts"]),
    ("Wh", &["Wh"], &["watt-hour", "watt-hours"]),
    ("kWh", &[], &["kwh", "kilowatt-hour", "kilowatt-hours"]),
    ("MWh", &["MWh"], &["megawatt-hour", "megawatt-hours"]),
    ("GWh", &["GWh"], &["gigawatt-hour", "gigawatt-hours"]),
    ("TWh", &["TWh"], &["terawatt-hour", "terawatt-hours"]),
    ("VA", &["VA"], &[]),
    ("kVA", &["kVA", "KVA"], &[]),
    ("MVA", &["MVA"], &[]),
    ("mAh", &[], &["mah"]),
    ("pF", &["pF"], &["picofarad", "picofarads"]),
    ("nF", &["nF"], &["nanofarad", "nanofarads"]),
    ("\u{b5}F", &["\u{b5}F", "uF"], &["microfarad", "microfarads"]),
    ("nA", &["nA"], &["nanoampere", "nanoamperes"]),
    (
        "\u{b5}A",
        &["\u{b5}A", "uA"],
        &["microampere", "microamperes", "microamp", "microamps"],
    ),
    ("mV", &["mV", "mv"], &["millivolt", "millivolts"]),
    ("V", &["V", "v"], &["volt", "volts"]),
    ("kV", &["kV", "KV", "kv"], &["kilovolt", "kilovolts"]),
    (
        "mA",
        &["mA", "ma"],
        &["milliampere", "milliamperes", "milliamp", "milliamps"],
    ),
    ("A", &["A"], &["ampere", "amperes", "amp", "amps"]),
    ("\u{3a9}", &["\u{3a9}"], &["ohm", "ohms"]),
    ("m\u{3a9}", &["m\u{3a9}"], &["milliohm", "milliohms"]),
    ("k\u{3a9}", &["k\u{3a9}"], &["kiloohm", "kiloohms"]),
    ("M\u{3a9}", &["M\u{3a9}"], &["megaohm", "megaohms", "megohm", "megohms"]),
    ("J", &["J"], &["joule", "joules"]),
    ("kJ", &["kJ"], &["kilojoule", "kilojoules"]),
    ("N", &["N"], &["newton", "newtons"]),
    ("Nm", &["Nm"], &[]),
    ("Ncm", &["Ncm"], &[]),
    ("Nmm", &["Nmm"], &[]),
    ("cal", &["cal"], &["calorie", "calories"]),
    ("kcal", &[], &["kcal", "kilocalorie", "kilocalories"]),
    ("Pa", &["Pa"], &["pascal", "pascals"]),
    ("hPa", &["hPa"], &[]),
    ("kPa", &["kPa"], &["kilopascal", "kilopascals"]),
    ("MPa", &["MPa"], &["megapascal", "megapascals"]),
    ("bar", &[], &["bar", "bars"]),
    ("mbar", &[], &["mbar", "millibar", "millibars"]),
    ("psi", &[], &["psi"]),
    ("dB", &[], &["db", "decibel", "decibels"]),
    ("dBm", &[], &["dbm"]),
    ("rpm", &[], &["rpm"]),
    ("fps", &[], &["fps"]),
    ("ppm", &[], &["ppm"]),
    ("px", &[], &["px", "pixel", "pixels"]),
    ("K", &["K"], &["kelvin"]),
    ("%", &["%"], &["percent", "pct", "prozent"]),
    ("\u{2030}", &["\u{2030}"], &[]),
    ("\u{b0}C", &["\u{b0}C", "\u{b0}c"], &["celsius"]),
    ("\u{b0}F", &["\u{b0}F", "\u{b0}f"], &["fahrenheit"]),
    ("\u{b0}", &["\u{b0}", "Grad"], &["degree", "degrees", "deg"]),
    ("$", &["$"], &["usd", "dollar", "dollars"]),
    ("\u{20ac}", &["\u{20ac}"], &["eur", "euro", "euros"]),
    ("\u{a3}", &["\u{a3}"], &["gbp"]),
    ("\u{a5}", &["\u{a5}"], &["jpy", "yen"]),
    ("\u{20b9}", &["\u{20b9}"], &["inr", "rupee", "rupees"]),
    ("CHF", &["CHF"], &[]),
    ("SEK", &["SEK"], &[]),
    ("NOK", &["NOK"], &[]),
    ("DKK", &["DKK"], &[]),
    ("PLN", &["PLN"], &[]),
    ("CZK", &["CZK"], &[]),
    ("CAD", &["CAD"], &[]),
    ("AUD", &["AUD"], &[]),
    ("NZD", &["NZD"], &[]),
    ("CNY", &["CNY"], &["yuan", "renminbi"]),
    ("KRW", &["KRW"], &[]),
    ("cent", &["\u{a2}"], &["cent", "cents"]),
];

/// Codes of currencies that also stand before the number ("EUR 120 million").
const CODES: &[&str] = &[
    "USD", "EUR", "GBP", "JPY", "INR", "CHF", "SEK", "NOK", "DKK", "PLN", "CZK", "CAD", "AUD", "NZD", "CNY", "KRW",
];

/// The units of time that a rate can have ("60 requests per minute", "$20 a month").
const TIMES: &[&str] = &["s", "min", "h", "day", "week", "month", "year"];

/// Words that say a rate in one word.
const ADVERBS: &[(&str, &str)] = &[
    ("hourly", "h"),
    ("daily", "day"),
    ("weekly", "week"),
    ("monthly", "month"),
    ("yearly", "year"),
    ("annually", "year"),
    ("annual", "year"),
    ("t\u{e4}glich", "day"),
    ("w\u{f6}chentlich", "week"),
    ("monatlich", "month"),
    ("j\u{e4}hrlich", "year"),
];

/// Words between the two ends of a range or before the last of a list ("5 to 8 bar", "200, 400 and 600 mg").
const JOINERS: &[&str] = &[
    "to", "and", "or", "through", "until", "bis", "und", "oder", "et", "\u{e0}", "ou", "y", "o",
];

/// Words that multiply a number, with their zeros. They are part of the number: "$5" is never found in "$5 billion".
/// German, French and Spanish words stand here only where they mean the same as the English word beside them; the German
/// "Billion" is a trillion and is told apart by its plural only.
const SCALES: &[(&str, u8, &[&str], &[&str])] = &[
    ("hundred", 2, &[], &["hundred"]),
    ("thousand", 3, &["k", "K"], &["thousand", "tausend", "mille"]),
    ("lakh", 5, &[], &["lakh", "lakhs"]),
    (
        "million",
        6,
        &["M"],
        &[
            "million",
            "mn",
            "mio",
            "millions",
            "millionen",
            "mill\u{f3}n",
            "millones",
        ],
    ),
    ("crore", 7, &[], &["crore", "crores"]),
    (
        "billion",
        9,
        &["B", "b"],
        &[
            "billion",
            "bn",
            "billions",
            "milliarde",
            "milliarden",
            "mrd",
            "milliard",
            "milliards",
        ],
    ),
    ("trillion", 12, &[], &["trillion", "tn", "trillions", "billionen"]),
];

/// The months, by the first three letters; "May" is a month only with a capital letter.
const MONTHS: &[(&str, &str)] = &[
    ("january", "01"),
    ("february", "02"),
    ("march", "03"),
    ("april", "04"),
    ("may", "05"),
    ("june", "06"),
    ("july", "07"),
    ("august", "08"),
    ("september", "09"),
    ("october", "10"),
    ("november", "11"),
    ("december", "12"),
];

/// The months in German, French and Spanish, where they are written differently.
const MORE_MONTHS: &[(&str, &[&str])] = &[
    ("01", &["januar", "janvier", "enero"]),
    ("02", &["februar", "f\u{e9}vrier", "febrero"]),
    ("03", &["m\u{e4}rz", "mars", "marzo"]),
    ("04", &["avril", "abril"]),
    ("05", &["mai", "mayo"]),
    ("06", &["juni", "juin", "junio"]),
    ("07", &["juli", "juillet", "julio"]),
    ("08", &["ao\u{fb}t", "agosto"]),
    ("09", &["septembre", "septiembre"]),
    ("10", &["oktober", "octobre", "octubre"]),
    ("11", &["novembre", "noviembre"]),
    ("12", &["dezember", "d\u{e9}cembre", "diciembre"]),
];

/// Words that may follow a number that stands for itself ("30 by default"). Another word after a number without a unit
/// names what is counted, so "5 retries" is not supported by "5 seconds".
const FUNCTION_WORDS: &[&str] = &[
    "a", "after", "also", "an", "and", "are", "as", "at", "because", "before", "both", "but", "by", "can", "each",
    "for", "from", "has", "have", "if", "in", "into", "is", "it", "less", "more", "must", "no", "not", "of", "on",
    "only", "or", "out", "per", "so", "than", "that", "the", "then", "there", "these", "this", "through", "to",
    "until", "was", "were", "when", "where", "which", "while", "will", "with",
];

/// Names of languages that stand behind the marks of a code block.
const LANGUAGES: &[&str] = &[
    "bash",
    "bat",
    "c",
    "cmd",
    "conf",
    "console",
    "cpp",
    "cs",
    "css",
    "csv",
    "diff",
    "dockerfile",
    "env",
    "go",
    "graphql",
    "html",
    "http",
    "ini",
    "java",
    "javascript",
    "js",
    "json",
    "jsonl",
    "jsx",
    "kotlin",
    "lua",
    "makefile",
    "markdown",
    "md",
    "nginx",
    "perl",
    "php",
    "plain",
    "plaintext",
    "powershell",
    "proto",
    "ps1",
    "py",
    "python",
    "r",
    "rb",
    "rs",
    "ruby",
    "rust",
    "sh",
    "shell",
    "sql",
    "swift",
    "text",
    "toml",
    "ts",
    "tsx",
    "txt",
    "typescript",
    "xml",
    "yaml",
    "yml",
    "zsh",
];

/// The digit zero of the scripts that write decimal numbers; the digits 1 to 9 follow each of them (Unicode general
/// category Nd). The mathematical digits U+1D7CE to U+1D7FF are five such rows and handled with them, and so are the small
/// lowered digits of U+2080 ("CO\u{2082}").
const ZEROS: &[u32] = &[
    0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6, 0xe50, 0xed0, 0xf20,
    0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0,
    0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0x2080, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6,
];

/// A letter of a script that puts spaces between words, a digit of any kind, or `_`. Chinese, Japanese, Korean and Thai
/// letters are left out: a number stands right beside them, so they cannot be a part of it.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || c == '_'
        || c.is_numeric()
        || (c.is_alphabetic() && matches!(c, '\u{aa}'..='\u{dff}' | '\u{1e00}'..='\u{1fff}'))
}

/// One character in the spelling in which texts are compared; `None` for characters that nobody sees (zero width spaces,
/// soft hyphens, marks of the writing direction): between two digits they would hide that a number goes on.
fn canonical_char(c: char) -> Option<char> {
    let n = c as u32;
    if matches!(n, 0xad | 0x34f | 0x61c | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfe00..=0xfe0f | 0xfeff)
    {
        return None;
    }
    // Full width forms of ASCII, used beside Chinese and Japanese text.
    let c = if (0xff01..=0xff5e).contains(&n) {
        char::from(u8::try_from(n - 0xfee0).unwrap_or(b' '))
    } else {
        c
    };
    if !c.is_ascii() {
        if let Some(zero) = ZEROS.iter().find(|z| (0..10).contains(&(c as u32).wrapping_sub(**z))) {
            return char::from_digit(c as u32 - zero, 10);
        }
    }
    Some(match c {
        // Minus signs and the dashes that stand for one or for a range. The long dash is a mark between two thoughts.
        '\u{2212}' | '\u{2010}'..='\u{2013}' | '\u{fe63}' => '-',
        '\u{2018}' | '\u{2019}' | '\u{2b9}' | '\u{2bc}' => '\'',
        '\u{3bc}' => '\u{b5}',
        '\u{2126}' => '\u{3a9}',
        '\u{d7}' => 'x',
        '\u{66b}' => '.',
        '\u{66c}' => ',',
        '\u{66a}' => '%',
        // The raised "o" of "n\u{ba}" is often typed for the sign of a degree.
        '\u{ba}' => '\u{b0}',
        c => c,
    })
}

/// Characters that stand for several: temperature and unit signs, and fractions.
fn canonical_pair(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{2103}' => "\u{b0}C",
        '\u{2109}' => "\u{b0}F",
        '\u{338e}' => "mg",
        '\u{338f}' => "kg",
        '\u{339c}' => "mm",
        '\u{339d}' => "cm",
        '\u{339e}' => "km",
        '\u{33a1}' => "m^2",
        '\u{bd}' => "1/2",
        '\u{bc}' => "1/4",
        '\u{be}' => "3/4",
        '\u{2153}' => "1/3",
        '\u{2154}' => "2/3",
        '\u{2155}' => "1/5",
        '\u{2156}' => "2/5",
        '\u{2157}' => "3/5",
        '\u{2158}' => "4/5",
        '\u{2159}' => "1/6",
        '\u{215a}' => "5/6",
        '\u{215b}' => "1/8",
        '\u{215c}' => "3/8",
        '\u{215d}' => "5/8",
        '\u{215e}' => "7/8",
        _ => return None,
    })
}

/// The digit or sign that a superscript character stands for.
fn superscript(c: char) -> Option<char> {
    Some(match c {
        '\u{b9}' => '1',
        '\u{b2}' => '2',
        '\u{b3}' => '3',
        '\u{2070}' => '0',
        '\u{2074}'..='\u{2079}' => char::from_digit(c as u32 - 0x2070, 10)?,
        '\u{207a}' => '+',
        '\u{207b}' => '-',
        _ => return None,
    })
}

/// A text in the one spelling in which passages and sentences are compared: the digits 0 to 9, one minus sign, one space
/// for any white space, `1200` for "1,200" and "1 200", `1.8` for "1,8", `10^-6` for a superscript, `1+1/2` for one and a
/// half.
fn canonical(text: &str) -> Vec<char> {
    let mut src: Vec<char> = Vec::with_capacity(text.len());
    let mut raised = false;
    let mut chars = text.chars().peekable();
    while let Some(raw) = chars.next() {
        // The real minus sign may stand apart from its number ("\u{2212} 5"); a hyphen there is a mark of a list.
        if raw == '\u{2212}' && src.last().is_none_or(|c| c.is_whitespace()) {
            while chars.next_if(|c| c.is_whitespace()).is_some() {}
        }
        let Some(c) = canonical_char(raw) else { continue };
        if let Some(s) = superscript(c) {
            if !raised {
                src.push('^');
            }
            raised = true;
            src.push(s);
            continue;
        }
        raised = false;
        match canonical_pair(c) {
            Some(p) => {
                // "1½" is one number, not eleven halves.
                if p.contains('/') && src.last().is_some_and(char::is_ascii_digit) {
                    src.push('+');
                }
                src.extend(p.chars());
            }
            None => src.push(c),
        }
    }
    let digit = |i: usize| src.get(i).is_some_and(char::is_ascii_digit);
    let mut out: Vec<char> = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c.is_ascii_digit() {
            let start = i;
            while digit(i) {
                i += 1;
            }
            let after_mark =
                start > 0 && matches!(src[start - 1], '.' | ',' | '+' | '/') && start > 1 && digit(start - 2);
            out.extend(&src[start..i]);
            // Thousands groups: one to three digits, then groups of exactly three behind the same mark. With a plain
            // space only after one or two digits: "128 256" are more likely two numbers.
            let len = i - start;
            if !after_mark && src[start] != '0' && (1..=3).contains(&len) {
                if let Some(&mark) = src.get(i) {
                    let group = |at: usize, mark: char| {
                        src.get(at) == Some(&mark) && digit(at + 1) && digit(at + 2) && digit(at + 3) && !digit(at + 4)
                    };
                    let is_mark = matches!(mark, ',' | '\'' | '_' | '\u{a0}' | '\u{202f}' | '\u{2007}' | '\u{2009}')
                        || (mark == ' ' && len < 3);
                    while is_mark && group(i, mark) {
                        out.extend(&src[i + 1..i + 4]);
                        i += 4;
                    }
                }
            }
            // "1 1/2" is one number.
            if src.get(i) == Some(&' ') && digit(i + 1) && len <= 3 && !after_mark {
                let mut k = i + 1;
                while digit(k) {
                    k += 1;
                }
                let fraction = src.get(k) == Some(&'/') && digit(k + 1) && k - i <= 3;
                let (mut e, first) = (k + 1, k + 1);
                while digit(e) {
                    e += 1;
                }
                if fraction && e - first <= 3 && src.get(e) != Some(&'/') {
                    out.push('+');
                    i += 1;
                    continue;
                }
            }
            continue;
        }
        let between_digits = i > 0 && digit(i - 1) && digit(i + 1);
        // "-20 \u{2026} 60" and "-20...60" are ranges like "-20-60".
        if i > 0 && digit(i - 1) && (c.is_whitespace() || matches!(c, '.' | '\u{2026}')) {
            let space = |mut k: usize| {
                while src.get(k).is_some_and(|c| c.is_whitespace()) {
                    k += 1;
                }
                k
            };
            let first = space(i);
            let mut k = first;
            while k < first + 3 && src.get(k) == Some(&'.') {
                k += 1;
            }
            let dots = if src.get(first) == Some(&'\u{2026}') {
                Some(first + 1)
            } else {
                (k >= first + 2 && src.get(k) != Some(&'.')).then_some(k)
            };
            if let Some(mut to) = dots.map(space) {
                to += usize::from(src.get(to) == Some(&'+'));
                if digit(to) || (src.get(to) == Some(&'-') && digit(to + 1)) {
                    out.push('-');
                    i = to;
                    continue;
                }
            }
        }
        match c {
            ',' if between_digits => {
                // One comma is a decimal sign ("1,8"), several are a list ("1,2,3").
                let mut a = i - 1;
                while a > 0 && digit(a - 1) {
                    a -= 1;
                }
                let mut b = i + 1;
                while digit(b) {
                    b += 1;
                }
                let more = |at: Option<usize>, step: Option<usize>| {
                    at.is_some_and(|p| src.get(p) == Some(&',')) && step.is_some_and(digit)
                };
                if more(a.checked_sub(1), a.checked_sub(2)) || more(Some(b), Some(b + 1)) {
                    out.extend([',', ' ']);
                } else {
                    out.push('.');
                }
            }
            '\u{b7}' if between_digits => out.push('.'),
            // "N\u{b7}m" is "Nm".
            '\u{b7}' if i > 0 && src[i - 1].is_alphabetic() && src.get(i + 1).is_some_and(|n| n.is_alphabetic()) => {}
            // "5 - 8" and "3 x 1.5" are written like "5-8" and "3x1.5".
            c if c.is_whitespace()
                && i > 0
                && digit(i - 1)
                && matches!(src.get(i + 1), Some('-' | 'x'))
                && src.get(i + 2).is_some_and(|s| s.is_whitespace())
                && digit(i + 3) =>
            {
                out.push(src[i + 1]);
                i += 3;
                continue;
            }
            c if c.is_whitespace() => {
                if out.last() != Some(&' ') {
                    out.push(' ');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// What stands between a token and the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gap {
    /// White space only: the next word can be the unit of this number.
    Space,
    /// A full stop and white space: the end of a sentence or of a short form ("Dec. 22", "22. Dezember", "5 Mio. Euro").
    Dot,
    Comma,
    /// A full stop, bracket, quote or any other mark, or the end.
    Mark,
}

/// A piece of text between white space and marks, with its place in the canonical text.
#[derive(Debug, Clone)]
struct Token {
    text: String,
    at: usize,
    gap: Gap,
}

/// Cuts a canonical text into tokens. Marks inside a value stay ("1.8", "10:30", "km/h", "x86_64", "SHA-256"), marks of
/// emphasis around a value go ("**5**", "_30 seconds_", "`30`").
fn tokens(text: &[char]) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut cur = String::new();
    let mut at = 0;
    let mut i = 0;
    let end = |cur: &mut String, at: usize, gap: Gap, out: &mut Vec<Token>| {
        let mut gap = gap;
        // Marks at the end of a word belong to the sentence, and so do most at its start. ".8" and "-5" keep theirs.
        let kept = cur.trim_end_matches(['.', ':', '\'', '-', '/', '+', '^']);
        if kept.len() < cur.len() {
            gap = if gap == Gap::Space && cur[kept.len()..] == *"." {
                Gap::Dot
            } else {
                Gap::Mark
            };
        }
        let mut t = kept.trim_start_matches([':', '\'', '/', '^']);
        while t.starts_with("--") || t.starts_with("..") {
            t = &t[1..];
        }
        if let Some(rest) = t.strip_prefix('.') {
            if !rest.starts_with(|c: char| c.is_ascii_digit()) {
                t = rest;
            }
        }
        if t.is_empty() {
            if let (Some(last), true) = (out.last_mut(), !cur.is_empty()) {
                last.gap = Gap::Mark;
            }
        } else {
            out.push(Token {
                text: t.to_string(),
                at,
                gap,
            });
        }
        cur.clear();
        if let Some(last) = out.last_mut() {
            last.gap = last.gap.max(gap);
        }
    };
    while i < text.len() {
        let c = text[i];
        let (prev, next) = (i.checked_sub(1).map(|p| text[p]), text.get(i + 1).copied());
        let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
        let word = |c: Option<char>| c.is_some_and(is_word);
        if matches!(c, '*' | '_' | '`') {
            let mut j = i;
            while text.get(j) == Some(&c) {
                j += 1;
            }
            let joins = word(prev) && word(text.get(j).copied());
            match (c, joins) {
                ('_', true) => cur.extend(&text[i..j]),
                ('*', true) if j - i == 1 => end(&mut cur, at, Gap::Mark, &mut out),
                _ => {}
            }
            i = j;
            continue;
        }
        let part = match c {
            ':' => digit(prev) && digit(next),
            '/' => prev.is_some_and(|p| !p.is_whitespace()) && next.is_some_and(|n| !n.is_whitespace()),
            '\'' => word(prev) && word(next),
            '.' | '-' | '+' | '^' | '%' | '\u{2030}' | '\u{b0}' | '\u{2032}' | '\u{2033}' | '\u{a2}' | '$'
            | '\u{20ac}' | '\u{a3}' | '\u{a5}' | '\u{20b9}' => true,
            c => is_word(c),
        };
        if part {
            if cur.is_empty() {
                at = i;
            }
            cur.push(c);
        } else {
            let gap = match c {
                ' ' => Gap::Space,
                ',' => Gap::Comma,
                _ => Gap::Mark,
            };
            end(&mut cur, at, gap, &mut out);
        }
        i += 1;
    }
    end(&mut cur, at, Gap::Mark, &mut out);
    // "minus 20 \u{b0}C" is "-20 \u{b0}C", but "10 minus 5" is a sum.
    let mut joined: Vec<Token> = Vec::with_capacity(out.len());
    for t in out {
        let sum = joined.len().checked_sub(2).map(|k| &joined[k]);
        let sum = sum.is_some_and(|b| b.gap == Gap::Space && b.text.contains(char::is_numeric));
        match joined.last_mut() {
            Some(m)
                if m.gap == Gap::Space
                    && !sum
                    && m.text.eq_ignore_ascii_case("minus")
                    && t.text.starts_with(|c: char| c.is_ascii_digit()) =>
            {
                (m.text, m.gap) = (format!("-{}", t.text), t.gap);
            }
            _ => joined.push(t),
        }
    }
    let mut out = joined;
    // "5 ms-10 ms": the dash behind a unit starts the other end of a range.
    let mut k = 1;
    while k < out.len() {
        let split = (out[k - 1].gap == Gap::Space && out[k - 1].text.ends_with(|c: char| c.is_ascii_digit()))
            .then(|| out[k].text.split_once('-'))
            .flatten()
            .filter(|(u, more)| unit(u).is_some() && amount(more).is_some())
            .map(|(u, more)| (u.to_string(), more.to_string()));
        if let Some((u, more)) = split {
            let (at, gap) = (out[k].at + u.chars().count() + 1, out[k].gap);
            (out[k].text, out[k].gap) = (u, Gap::Mark);
            out.insert(k + 1, Token { text: more, at, gap });
        }
        k += 1;
    }
    out
}

/// The one spelling of a unit, also of a rate ("MB/s", "mg/kg") or a power ("m^2"); `None` when `word` is none.
fn unit(word: &str) -> Option<String> {
    if let Some((first, rest)) = word.split_once('/') {
        let mut out = unit(first)?;
        for part in rest.split('/') {
            if part.is_empty() || !part.chars().all(|c| c.is_alphanumeric() || c == '^' || c == '-') {
                return None;
            }
            out.push('/');
            out.push_str(&unit(part).unwrap_or_else(|| part.to_lowercase()));
        }
        return Some(out);
    }
    if let Some((base, power)) = word.split_once('^') {
        let digits = power.trim_start_matches(['-', '+']);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(format!("{}^{power}", unit(base)?));
    }
    let low = word.to_lowercase();
    // "5 millions d'euros"
    let low = low.strip_prefix("d'").unwrap_or(&low).to_string();
    UNITS
        .iter()
        .find(|(_, exact, _)| exact.contains(&word))
        .or_else(|| UNITS.iter().find(|(_, _, any)| any.contains(&low.as_str())))
        .map(|(u, _, _)| u.to_string())
}

/// The scale word `word` stands for. `glued`: written directly behind the number, where one letter is enough ("$5M").
fn scale(word: &str, glued: bool) -> Option<&'static str> {
    let low = word.to_lowercase();
    SCALES
        .iter()
        .find(|(_, _, short, long)| long.contains(&low.as_str()) || (glued && short.contains(&word)))
        .map(|(s, _, _, _)| *s)
}

/// The number under which an amount is compared: "5 million", "5M" and "5000000" are one.
///
/// Security: only digits are moved, nothing is parsed or rounded, and a long number stays as it is (CWE-190).
fn key(num: &str) -> String {
    let Some((n, zeros)) = num
        .split_once(' ')
        .and_then(|(n, s)| Some((n, usize::from(SCALES.iter().find(|x| x.0 == s)?.1))))
    else {
        return num.to_string();
    };
    let (sign, n) = n.strip_prefix('-').map_or(("", n), |n| ("-", n));
    let (whole, part) = n.split_once('.').unwrap_or((n, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || whole.len() > 15 || part.len() > zeros || !digits(whole) || !digits(part) {
        return num.to_string();
    }
    let all = format!("{whole}{part}{}", "0".repeat(zeros - part.len()));
    match all.trim_start_matches('0') {
        "" => num.to_string(),
        all => format!("{sign}{all}"),
    }
}

/// The unit of time that `word` stands for, one of [`TIMES`].
fn time(word: &str) -> Option<&'static str> {
    let u = unit(word)?;
    TIMES.iter().find(|t| **t == u).copied()
}

/// Splits "$/user/month", "mg/day" and "/min" into the amount's own unit ("" for none) and the time of the rate.
///
/// "MB/s", "km/h" and "l/min" stay whole: a speed says nothing about "100 MB" or "5 km" alone. "$20/month" and "4 g/day"
/// are also written "$20 a month" and "a daily dose of 4 g", so there the time is compared apart from the unit.
fn rate_of(unit: &str) -> Option<(&str, &'static str)> {
    let (base, last) = unit.rsplit_once('/')?;
    let time = *TIMES.iter().find(|t| **t == last)?;
    // The first part is the money, what it is paid for ("user") stands behind.
    let first = base.split('/').next().unwrap_or(base);
    let money = first.ends_with(['$', '\u{20ac}', '\u{a3}', '\u{a5}', '\u{20b9}']) || CODES.contains(&first);
    let short = matches!(time, "s" | "min" | "h");
    (money || base.is_empty() || !short).then_some((if money { first } else { base }, time))
}

/// The time of a rate that starts at token `i`, and its last token: "per minute", "a month", "each day",
/// "requests/minute"; not "a second" and "every second", which also mean the next one.
fn rate_at(toks: &[Token], i: usize) -> Option<(&'static str, usize)> {
    let t = toks.get(i)?;
    if let Some((first, last)) = t.text.rsplit_once('/') {
        // "MB/s" is a unit and was read with its number.
        let word = first.starts_with(char::is_alphabetic) && !first.contains(char::is_numeric);
        return time(last).filter(|_| word && unit(&t.text).is_none()).map(|r| (r, i));
    }
    let low = t.text.to_lowercase();
    let per = matches!(low.as_str(), "per" | "pro" | "par" | "je");
    if t.gap != Gap::Space || !(per || matches!(low.as_str(), "a" | "an" | "each" | "every")) {
        return None;
    }
    let r = time(&toks.get(i + 1)?.text)?;
    (per || r != "s").then_some((r, i + 1))
}

/// The time of the rate that the amount up to token `at` belongs to: "60 requests per minute", "$20 per user per month",
/// "500 mg three times a day", "2 tablets daily". A few words may stand between, but no other number and no "and".
fn rate_behind(toks: &[Token], at: usize) -> Option<&'static str> {
    for k in at + 1..(at + 6).min(toks.len()) {
        let t = &toks[k];
        let low = t.text.to_lowercase();
        if toks[k - 1].gap != Gap::Space || low.contains(char::is_numeric) {
            return None;
        }
        if let Some((r, _)) = rate_at(toks, k) {
            return Some(r);
        }
        if let Some((_, r)) = ADVERBS.iter().find(|(w, _)| *w == low) {
            return Some(r);
        }
        if FUNCTION_WORDS.contains(&low.as_str()) && !matches!(low.as_str(), "of" | "the" | "per" | "a" | "an") {
            return None;
        }
    }
    None
}

/// The number of a month ("12") from its English name or the usual short form.
fn month(word: &str) -> Option<&'static str> {
    let low = word.to_lowercase();
    if low == "may" && !word.starts_with('M') {
        return None;
    }
    MONTHS
        .iter()
        .find(|(name, _)| {
            *name == low || (low.len() == 3 && name.starts_with(&low)) || (low == "sept" && *name == "september")
        })
        .map(|(_, n)| *n)
        .or_else(|| {
            MORE_MONTHS
                .iter()
                .find(|(_, names)| names.contains(&low.as_str()))
                .map(|(n, _)| *n)
        })
}

/// One value: an amount (number, unit) or a name with a digit in it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Amount {
        /// Sign, digits and scale word ("-5", "1200", "5 million", "10:30", "2026-12-22").
        num: String,
        unit: Option<String>,
        /// Without a unit: the word that follows, unless it is one of [`FUNCTION_WORDS`].
        word: Option<String>,
        /// The bare number does not stand for this amount ("5" for "section 5A", "22" for "22 December").
        strict: bool,
        /// The time of the rate the amount belongs to, one of [`TIMES`] ("60 requests per minute").
        rate: Option<&'static str>,
    },
    Name(String),
    /// A rate in words ("three times a day"): the passage must speak of the same time.
    Rate(&'static str),
}

impl Value {
    fn amount(num: impl Into<String>, unit: Option<&str>) -> Value {
        Value::Amount {
            num: num.into(),
            unit: unit.map(str::to_string),
            word: None,
            strict: false,
            rate: None,
        }
    }
    fn strict(num: impl Into<String>, unit: &str) -> Value {
        Value::Amount {
            num: num.into(),
            unit: Some(unit.into()),
            word: None,
            strict: true,
            rate: None,
        }
    }
}

impl Found {
    /// A value of the tokens `from` to `to` with these readings, and what it says as well.
    fn new(from: usize, to: usize, any: Vec<Value>, also: Vec<Value>) -> Found {
        Found {
            from,
            to,
            any,
            also,
            near: None,
        }
    }
}

/// A value found in a text.
#[derive(Debug, Clone)]
struct Found {
    /// The first and the last token of it.
    from: usize,
    to: usize,
    /// The readings of it. A sentence needs one of them.
    any: Vec<Value>,
    /// What a passage that holds it says as well: the year of a date, the port of an address.
    also: Vec<Value>,
    /// A word that a passage must hold somewhere when it holds the bare number only: "SHA" for "SHA 256", "alpha" for
    /// "1.2.3-alpha", "core" for "24-core".
    near: Option<String>,
}

/// How many bytes at the start of `s` are a number: digits with `.`, `:`, `/`, `+` or `x` between them, and an exponent.
/// 0 when `s` starts with none.
fn number_len(s: &str) -> usize {
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let mut i = usize::from(b.first() == Some(&b'.'));
    if !digit(i) {
        return 0;
    }
    while digit(i) || (matches!(b.get(i), Some(b'.' | b':' | b'/' | b'+' | b'x' | b'X')) && digit(i + 1)) {
        i += 1;
    }
    // "1e-5", "10^-6"
    if matches!(b.get(i), Some(b'e' | b'E' | b'^')) {
        let mut k = i + 1 + usize::from(matches!(b.get(i + 1), Some(b'+' | b'-')));
        if digit(k) {
            while digit(k) {
                k += 1;
            }
            if !s[k..].starts_with(is_word) {
                i = k;
            }
        }
    }
    i
}

/// A token as an amount: sign, currency, number, scale and unit; `None` when anything else is in it.
///
/// Returns: the number with sign and scale, the unit, and whether the unit is one letter glued to the number.
fn amount(token: &str) -> Option<(String, Option<String>, bool)> {
    let mut s = token;
    let (mut minus, mut money) = (false, None);
    loop {
        if let (Some(rest), false) = (s.strip_prefix('-'), minus) {
            (minus, s) = (true, rest);
        } else if let Some(rest) = s.strip_prefix('+') {
            s = rest;
        } else if let (Some(at), None) = (s.find(['$', '\u{20ac}', '\u{a3}', '\u{a5}', '\u{20b9}']), &money) {
            // "$5", "US$5"; another country's dollar is another currency.
            let country = &s[..at];
            if country.len() > 3 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
                break;
            }
            let sign = s[at..].chars().next()?;
            money = Some(if matches!(country, "" | "US") {
                sign.to_string()
            } else {
                format!("{country}{sign}")
            });
            s = &s[at + sign.len_utf8()..];
        } else {
            break;
        }
    }
    let n = number_len(s);
    if n == 0 {
        return None;
    }
    let (digits, rest) = s.split_at(n);
    let mut num = digits.to_ascii_lowercase().replace("e+", "e").replace("^+", "^");
    if num.starts_with('.') {
        num.insert(0, '0');
    }
    if minus {
        num.insert(0, '-');
    }
    if rest.is_empty() {
        return Some((num, money, false));
    }
    // "\u{20ac}5m" is money, "5m" a length.
    if let Some(sc) = scale(rest, true).or((money.is_some() && rest == "m").then_some("million")) {
        return Some((format!("{num} {sc}"), money, false));
    }
    if let Some(per) = rest.strip_prefix('/') {
        // "5/day", "$5/h", "$10/user/month"
        let word = per
            .split('/')
            .all(|p| !p.is_empty() && p.chars().all(char::is_alphabetic));
        let u: Vec<String> = per
            .split('/')
            .map(|p| unit(p).unwrap_or_else(|| p.to_lowercase()))
            .collect();
        return word.then(|| {
            (
                num,
                Some(format!("{}/{}", money.unwrap_or_default(), u.join("/"))),
                false,
            )
        });
    }
    // "5-second", "32-GB", "5mm-thick", "64-bit-wide"
    let glued = !rest.starts_with('-');
    let body = rest.strip_prefix('-').unwrap_or(rest);
    let u = unit(body).or_else(|| {
        let (first, more) = body.split_once('-')?;
        more.chars()
            .all(|c| c.is_lowercase() || c == '-')
            .then(|| unit(first))?
    })?;
    if money.is_some() {
        return None;
    }
    let letter = glued && body.len() == 1 && body.starts_with(|c: char| c.is_ascii_uppercase());
    Some((num, Some(u), letter))
}

/// The two ends of a range in one token ("5-8", "90%-95%", "-10--5", "$5-8"); each takes the unit of the other when it
/// has none of its own.
fn range(token: &str) -> Option<[(String, Option<String>); 2]> {
    for (p, _) in token.match_indices('-').filter(|(p, _)| *p > 0) {
        if let (Some((a, ua, _)), Some((b, ub, _))) = (amount(&token[..p]), amount(&token[p + 1..])) {
            let first = ua.clone().or_else(|| ub.clone());
            // "$5-8M"
            let a = same_scale(&a, &b).unwrap_or(a);
            return Some([(a, first), (b, ub.or(ua))]);
        }
    }
    None
}

/// The first end of "5-8 million" with the scale word of the second; `None` when it needs none.
fn same_scale(a: &str, b: &str) -> Option<String> {
    let (_, sc) = b.split_once(' ')?;
    (!a.contains([' ', ':', '/'])).then(|| format!("{a} {sc}"))
}

/// The date in "22.12.2026" (day, month, year), "2026/12/22", or "12/22/2026" and "22/12/2026" where only one reading is
/// a date: year, month and day with two digits.
fn numeric_date(token: &str) -> Option<[String; 3]> {
    let mark = token.chars().find(|c| matches!(c, '.' | '/'))?;
    let p: Vec<&str> = token.split(mark).collect();
    let [a, b, c] = p[..] else { return None };
    let int = |s: &str, max: u16| {
        let good = (1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        good && s.parse::<u16>().is_ok_and(|n| (1..=max).contains(&n))
    };
    let year = |s: &str| s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()) && matches!(&s[..2], "19" | "20");
    let (y, m, d) = if year(a) && mark == '/' && int(b, 12) && int(c, 31) {
        (a, b, c)
    } else if year(c) && int(a, 31) && int(b, 12) && (mark == '.' || !int(a, 12) || a == b) {
        (c, b, a)
    } else if year(c) && mark == '/' && int(a, 12) && int(b, 31) && !int(b, 12) {
        (c, a, b)
    } else {
        return None;
    };
    Some([y.to_string(), format!("{m:0>2}"), format!("{d:0>2}")])
}

/// "2026-12-22", also with a time behind it ("2026-12-22T10:30:00Z"): the parts of the date, and the time.
fn iso_date(token: &str) -> Option<([&str; 3], Option<&str>)> {
    let b = token.as_bytes();
    let good = b.len() >= 10
        && b[..10].iter().enumerate().all(|(i, c)| {
            if matches!(i, 4 | 7) {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    if !good {
        return None;
    }
    // SECURITY: the first ten bytes are ASCII here, so the cuts are at character boundaries (CWE-135).
    let rest = &token[10..];
    let time = rest.strip_prefix(['T', 't']);
    (rest.is_empty() || time.is_some()).then_some(([&token[..4], &token[5..7], &token[8..10]], time))
}

/// What a passage with a date says: the day of a month, the month of a year, and the year.
fn date_parts(y: Option<&str>, m: &str, d: Option<&str>) -> Vec<Value> {
    let m = format!("month {m}");
    let mut out = Vec::new();
    if let Some(d) = d {
        out.push(Value::strict(d.trim_start_matches('0'), &m));
    }
    if let Some(y) = y {
        out.push(Value::strict(y, &m));
        out.push(Value::amount(y, None));
    }
    out
}

/// A name in its one spelling: lower case, without the dash between a letter and a digit ("SHA-256" is "sha256").
fn name(token: &str) -> String {
    let c: Vec<char> = token
        .trim_matches(['-', '+'])
        .chars()
        .flat_map(char::to_lowercase)
        .collect();
    let glue =
        |i: usize| c[i] == '-' && i > 0 && c[i - 1].is_alphabetic() && c.get(i + 1).is_some_and(|n| n.is_numeric());
    (0..c.len()).filter(|i| !glue(*i)).map(|i| c[i]).collect()
}

/// The values of a text, in order.
fn values(toks: &[Token]) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let mut found = date_at(toks, i).unwrap_or_else(|| token_values(toks, i));
        if found.is_empty() {
            let rate = rate_at(toks, i).or_else(|| {
                // "three times daily", "once weekly"
                let low = toks[i].text.to_lowercase();
                let (_, r) = ADVERBS.iter().find(|(w, _)| *w == low)?;
                let before = &toks[i.checked_sub(1)?];
                let times = matches!(before.text.to_lowercase().as_str(), "once" | "twice" | "times" | "mal");
                (times && before.gap == Gap::Space).then_some((*r, i))
            });
            found.extend(rate.map(|(r, to)| Found::new(i, to, vec![Value::Rate(r)], vec![])));
        }
        i = found.iter().map(|f| f.to + 1).max().unwrap_or(i + 1);
        out.extend(found);
    }
    // "5 to 8 bar", "200, 400 and 600 mg": the unit and scale of the last number are those of the others, too.
    for k in (1..out.len()).rev() {
        let (a, b) = out.split_at_mut(k);
        let (Some(a), Some(b)) = (a.last_mut(), b.first()) else {
            continue;
        };
        let (gap, word) = (toks[a.to].gap, toks.get(a.to + 1));
        let joined = (b.from == a.to + 1 && gap == Gap::Comma)
            || (b.from == a.to + 2
                && gap <= Gap::Comma
                && word.is_some_and(|w| w.gap == Gap::Space && JOINERS.contains(&w.text.as_str())));
        let Some(Value::Amount { num, unit: ua, .. }) = a.any.first() else {
            continue;
        };
        // The unit that `b` took from its right neighbour goes on to the left.
        let taken = b.also.last();
        let bare = matches!(b.any.first(), Some(Value::Amount { unit: None, .. }));
        let Some(Value::Amount {
            num: nb,
            unit: Some(ub),
            strict: false,
            ..
        }) = (if bare { taken } else { b.any.first() })
        else {
            continue;
        };
        let degrees = ua.as_deref() == Some("\u{b0}") && ub.starts_with('\u{b0}') && ua.as_ref() != Some(ub);
        if joined && (ua.is_none() || degrees) {
            let num = same_scale(num, nb).unwrap_or_else(|| num.clone());
            let value = Value::amount(num, Some(ub));
            if degrees {
                a.any.push(value.clone());
            }
            a.also.push(value);
        }
    }
    out
}

/// The dates in words that start at token `i`: "22 December 2026", "Dec. 22, 2026", "the 22nd of December", "December
/// 2026", "5-7 May 2026" and "May 5 to 7, 2026" (two dates).
fn date_at(toks: &[Token], i: usize) -> Option<Vec<Found>> {
    fn int(t: &str, len: std::ops::RangeInclusive<usize>) -> Option<&str> {
        (len.contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit())).then_some(t)
    }
    fn day(t: &str) -> Option<&str> {
        let t = ["st", "nd", "rd", "th"]
            .iter()
            .find_map(|s| t.strip_suffix(s))
            .unwrap_or(t);
        int(t, 1..=2).filter(|d| d.parse::<u8>().is_ok_and(|n| (1..=31).contains(&n)))
    }
    let text = |k: usize| toks.get(k).map_or("", |t| t.text.as_str());
    let gap = |k: usize| toks.get(k).map_or(Gap::Mark, |t| t.gap);
    // The days at token `k` ("5", "5-7", "5 to 7", "5, 6 and 7") and the last token of them. `list`: also with commas.
    // SECURITY: four days at most, so a long list of numbers costs one look at each (CWE-400).
    let days = |k: usize, list: bool| -> Option<(Vec<&str>, usize)> {
        let mut out = match text(k).split_once('-') {
            Some((a, b)) => vec![day(a)?, day(b)?],
            None => vec![day(text(k))?],
        };
        let mut at = k;
        while out.len() < 4 {
            let next = if gap(at) == Gap::Space && gap(at + 1) == Gap::Space && JOINERS.contains(&text(at + 1)) {
                at + 2
            } else if list && gap(at) == Gap::Comma {
                at + 1
            } else {
                break;
            };
            let Some(d) = day(text(next)) else { break };
            let whole =
                list || gap(next) != Gap::Space || year(text(next + 1)) || FUNCTION_WORDS.contains(&text(next + 1));
            if !whole {
                break;
            }
            out.push(d);
            at = next;
        }
        Some((out, at))
    };
    fn year(t: &str) -> bool {
        t.len() == 4 && t.bytes().all(|b| b.is_ascii_digit())
    }
    let (days, m, mut to, month_last) = if let Some((d, last)) = days(i, true) {
        // "22nd of December", "22 de diciembre"
        let of = matches!(text(last + 1), "of" | "de") && gap(last) == Gap::Space && gap(last + 1) == Gap::Space;
        let k = last + 1 + usize::from(of);
        let m = month(text(k))?;
        // "22. Dezember" is a date; in "It has 22. December was cold." a sentence ends.
        let german = || {
            year(text(k + 1))
                || MORE_MONTHS
                    .iter()
                    .any(|(_, n)| n.contains(&text(k).to_lowercase().as_str()))
        };
        if !(gap(last) == Gap::Space || (gap(last) == Gap::Dot && german())) {
            return None;
        }
        (d, m, k, true)
    } else {
        let m = month(text(i))?;
        // "Dec. 22"
        if !(gap(i) == Gap::Space || (gap(i) == Gap::Dot && text(i).chars().count() <= 4)) {
            return None;
        }
        match days(i + 1, false) {
            Some((d, last)) => (d, m, last, false),
            None => {
                int(text(i + 1), 4..=4)?;
                (Vec::new(), m, i, true)
            }
        }
    };
    let of = matches!(text(to + 1), "of" | "de") && gap(to) == Gap::Space && gap(to + 1) == Gap::Space;
    let near = gap(to) <= Gap::Comma && (month_last || gap(to) != Gap::Dot);
    let y = int(text(to + 1 + usize::from(of)), 4..=4).filter(|_| near);
    if y.is_some() {
        to += 1 + usize::from(of);
    }
    let found = |any: Value, d: Option<&str>| Found::new(i, to, vec![any], date_parts(y, m, d));
    if days.is_empty() {
        return Some(vec![found(Value::strict(y?, &format!("month {m}")), None)]);
    }
    let one = |d: &str| match y {
        Some(y) => Value::amount(format!("{y}-{m}-{d:0>2}"), None),
        None => Value::strict(d.trim_start_matches('0'), &format!("month {m}")),
    };
    Some(days.into_iter().map(|d| found(one(d), Some(d))).collect())
}

/// What stands behind a number.
struct Behind {
    /// The last token of the amount.
    to: usize,
    /// The word that follows when there is no unit.
    word: Option<String>,
    rate: Option<&'static str>,
}

/// Reads the scale, the unit and the rate behind token `i` into `num`, `u` and the answer.
fn behind(toks: &[Token], i: usize, num: &mut String, u: &mut Option<String>) -> Behind {
    let mut at = i;
    let next = |at: usize| {
        let t = toks.get(at)?;
        // "5 Mio. Euro"
        let short = t.gap == Gap::Dot && matches!(t.text.as_str(), "Mio" | "Mrd");
        toks.get(at + 1)
            .filter(|_| t.gap == Gap::Space || short)
            .map(|t| t.text.as_str())
    };
    if let Some(sc) = next(at).and_then(|w| scale(w, false)) {
        num.push(' ');
        num.push_str(sc);
        at += 1;
    }
    let head =
        |w: &str| unit(w).or_else(|| unit(w.split_once('-').filter(|(_, r)| r.chars().all(char::is_lowercase))?.0));
    // "5 million US dollars"
    if next(at) == Some("US") && next(at + 1).and_then(unit).as_deref() == Some("$") {
        at += 1;
    }
    match next(at).map(|w| (w, head(w))) {
        Some(("per", _)) if u.is_none() && next(at + 1).is_some_and(|w| w == "cent") => {
            *u = Some("%".into());
            at += 2;
        }
        Some((_, Some(w))) if u.is_none() || *u == Some(w.clone()) => {
            *u = Some(w);
            at += 1;
        }
        _ => {}
    }
    if u.as_deref() == Some("\u{b0}") {
        let kind = next(at).map(str::to_lowercase);
        let full = match kind.as_deref() {
            Some("c" | "celsius") => Some("\u{b0}C"),
            Some("f" | "fahrenheit") => Some("\u{b0}F"),
            _ => None,
        };
        if let Some(full) = full {
            *u = Some(full.into());
            at += 1;
        }
    }
    // "5 mg per kg", "100 MB per second", "5 km an hour", "$20 a month"
    let per = next(at)
        .map(str::to_lowercase)
        .filter(|w| matches!(w.as_str(), "per" | "pro" | "par" | "je" | "a" | "an"));
    if let Some((w, per)) = per.and_then(|p| Some((unit(next(at + 1)?)?, p == "per"))) {
        if per || TIMES.contains(&w.as_str()) {
            *u = Some(format!("{}/{w}", u.as_deref().unwrap_or("")));
            at += 2;
        }
    }
    let direct = u.as_deref().and_then(rate_of).map(|(own, r)| (own.to_string(), r));
    let speed = u.as_deref().is_some_and(|u| u.contains('/')) && direct.is_none();
    let rate = match &direct {
        Some((own, r)) => {
            *u = (!own.is_empty()).then(|| own.clone());
            Some(*r)
        }
        None if speed => None,
        None => rate_behind(toks, at),
    };
    // "9:00 AM" is "9 AM".
    if matches!(u.as_deref(), Some("am" | "pm")) {
        if let Some(hour) = num.strip_suffix(":00") {
            *num = hour.to_string();
        }
    }
    let word = next(at)
        .map(str::to_lowercase)
        .filter(|w| u.is_none() && w.contains(char::is_alphabetic) && !w.contains(char::is_numeric))
        .filter(|w| direct.is_none() && !FUNCTION_WORDS.contains(&w.as_str()));
    Behind { to: at, word, rate }
}

/// The values of token `i` (with the unit behind it); empty when there is no digit in it.
fn token_values(toks: &[Token], i: usize) -> Vec<Found> {
    let t = toks[i].text.as_str();
    if !t.contains(char::is_numeric) {
        return Vec::new();
    }
    let one = |any: Vec<Value>, also: Vec<Value>, to: usize| Found::new(i, to, any, also);
    if let Some(([y, m, d], time)) = iso_date(t) {
        let mut out = vec![one(
            vec![Value::amount(format!("{y}-{m}-{d}"), None)],
            date_parts(Some(y), m, Some(d)),
            i,
        )];
        if let Some(time) = time.map(|t| t.trim_end_matches(['Z', 'z'])).filter(|t| !t.is_empty()) {
            // "10:30:00+01:00" says 10:30, too; the distance to UTC is no value of its own.
            let local = time.split(['+', '-']).next().unwrap_or(time);
            let mut also = clock(local);
            also.push(Value::amount(local, None));
            out.push(one(vec![Value::amount(time, None)], also, i));
        }
        return out;
    }
    if let Some([y, m, d]) = numeric_date(t) {
        let date = Value::amount(format!("{y}-{m}-{d}"), None);
        return vec![one(vec![date], date_parts(Some(&y), &m, Some(&d)), i)];
    }
    // "2026-12"
    if let Some((y, m)) = t.split_once('-').filter(|(y, m)| {
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        y.len() == 4
            && m.len() == 2
            && digits(y)
            && digits(m)
            && matches!(&y[..2], "19" | "20")
            && ("01"..="12").contains(m)
    }) {
        let month = Value::strict(y, &format!("month {m}"));
        return vec![one(vec![month], date_parts(Some(y), m, None), i)];
    }
    if let Some((mut num, mut u, letter)) = amount(t) {
        let Behind { to, word, rate } = behind(toks, i, &mut num, &mut u);
        let before = i.checked_sub(1).map(|b| &toks[b]).filter(|b| b.gap == Gap::Space);
        // "EUR 120 million"
        let code = before.filter(|b| u.is_none() && CODES.contains(&b.text.as_str()));
        if let Some(code) = code {
            u = unit(&code.text);
        }
        let mut any = vec![Value::Amount {
            num: num.clone(),
            word: word.filter(|_| u.is_none()),
            unit: u.clone(),
            strict: letter,
            rate,
        }];
        let mut also = clock(&num);
        also.extend(factors(&num, u.as_deref()));
        // "the 1990s" are ten years, "1800s" alone may also be seconds; neither says "1990".
        if to == i && num.len() == 4 && num.ends_with('0') && num.starts_with(['1', '2']) && t.ends_with("0s") {
            let years = i > 0 && ["the", "early", "mid", "late"].contains(&toks[i - 1].text.to_lowercase().as_str());
            let name = Value::Name(format!("{num}s"));
            let any = if years {
                vec![name]
            } else {
                vec![name, Value::strict(num, "s")]
            };
            return vec![one(any, vec![], i)];
        }
        // "64B" are bytes or billions, "300K" thousands or kelvin.
        if let (Some(plain), Some(letter)) = (
            num.split(' ').next(),
            t.chars().next_back().filter(|c| "BK".contains(*c)),
        ) {
            if to == i && u.is_none() && plain != num {
                any.push(Value::strict(plain, &letter.to_string()));
            }
        }
        // "SHA 256" is "SHA-256" and "version 1.25" is "v1.25".
        let mut near = None;
        if u.is_none() {
            // SECURITY: "GTX 3060" and "DIN 9001" are names: 3060 alone does not support them (OWASP LLM09).
            let year = num.len() == 4 && matches!(&num[..2], "19" | "20");
            near = before
                .map(|b| b.text.as_str())
                .filter(|b| !year && (2..=6).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_uppercase()))
                .map(str::to_lowercase);
            let before = before
                .map(|b| b.text.to_lowercase())
                .filter(|b| b.chars().all(char::is_alphabetic));
            if num.contains('.') || matches!(before.as_deref(), Some("version" | "release" | "v")) {
                also.push(Value::Name(format!("v{num}")));
            }
            match before.as_deref() {
                Some("version" | "release" | "v") => any.push(Value::Name(format!("v{num}"))),
                Some(b) if !FUNCTION_WORDS.contains(&b) => any.push(Value::Name(format!("{b}{num}"))),
                _ => {}
            }
        }
        return vec![Found {
            near,
            ..one(any, also, to)
        }];
    }
    if let Some([(mut a, mut ua), (mut b, mut ub)]) = range(t) {
        let Behind { to, rate, .. } = behind(toks, i, &mut b, &mut ub);
        // "20\u{b0}-25 \u{b0}C" and "5-8 million"
        if ua.as_deref().is_none_or(|u| u == "\u{b0}") {
            ua = ub.clone();
        }
        a = same_scale(&a, &b).unwrap_or(a);
        if let (Some("am" | "pm"), Some(hour)) = (ua.as_deref(), a.strip_suffix(":00")) {
            a = hour.to_string();
        }
        let end = |num: String, unit: Option<String>| Value::Amount {
            num,
            unit: unit.and_then(|u| match rate_of(&u) {
                Some(("", _)) => None,
                Some((own, _)) => Some(own.to_string()),
                None => Some(u),
            }),
            word: None,
            strict: false,
            rate,
        };
        return vec![one(vec![end(a, ua)], vec![], to), one(vec![end(b, ub)], vec![], to)];
    }
    // "8-core", "24-port": the number, and the word that says what is counted.
    if let Some((n, word)) = t
        .split_once('-')
        .filter(|(n, w)| !n.is_empty() && w.chars().count() > 1)
    {
        if let (Some((num, None, _)), true) = (amount(n), word.chars().all(|c| c.is_alphabetic() || c == '-')) {
            // SECURITY: the word belongs to the value: "1.2.3-alpha" is not "1.2.3-beta" (OWASP LLM09).
            let near = word.split('-').find(|w| !w.is_empty()).map(str::to_lowercase);
            let value = Value::Amount {
                num,
                unit: None,
                word: Some(word.to_lowercase()),
                strict: false,
                rate: rate_behind(toks, i),
            };
            return vec![Found {
                near,
                ..one(vec![value], vec![], i)
            }];
        }
    }
    let whole = name(t);
    let mut also = Vec::new();
    // "v1.25" also says 1.25; "x86_64-linux" is an x86_64; a path holds the names between its slashes.
    if let Some((num, None, _)) = whole.strip_prefix('v').and_then(amount) {
        if num.contains('.') {
            also.push(Value::amount(num, None));
        }
    }
    let mut short = whole.as_str();
    while let Some((left, right)) = short.rsplit_once('-') {
        if right.len() < 2 || !right.chars().all(char::is_lowercase) || !left.contains(char::is_numeric) {
            break;
        }
        also.push(Value::Name(left.to_string()));
        short = left;
    }
    if t.contains('/') {
        for part in t.split('/').filter(|p| !p.is_empty()) {
            let lone = [Token {
                text: part.to_string(),
                at: 0,
                gap: Gap::Mark,
            }];
            // The parts hold no slash, so this goes one level deep (CWE-674).
            for f in token_values(&lone, 0) {
                also.extend(f.any);
                also.extend(f.also);
            }
        }
    }
    vec![one(vec![Value::Name(whole)], also, i)]
}

/// What "4x8 GB" and "10x20x30 cm" say as well: each number, with the unit when it is one of length, else only the last.
fn factors(num: &str, unit: Option<&str>) -> Vec<Value> {
    // "50/60 Hz" are two frequencies; other numbers with a slash are fractions ("1/2 inch").
    if let (Some("Hz"), Some((a, b))) = (unit, num.split_once('/')) {
        return [a, b].map(|p| Value::amount(p, unit)).into();
    }
    let parts: Vec<&str> = num.split('x').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty() || amount(p).is_none()) {
        return Vec::new();
    }
    let length = matches!(unit, Some("mm" | "cm" | "m" | "\u{b5}m" | "in" | "ft"));
    let last = parts.len() - 1;
    let one = |(i, p): (usize, &&str)| Value::Amount {
        num: p.to_string(),
        unit: unit.filter(|_| length || i == last).map(str::to_string),
        // SECURITY: "4 x 8 GB" does not say 4 GB, also not next to a column in GB.
        word: (!length && i < last).then(|| "x".to_string()),
        strict: false,
        rate: None,
    };
    parts.iter().enumerate().map(one).collect()
}

/// What "10:30:00" (also 10:30), "127.0.0.1:20128" (the address and the port), "20128:20128" (two ports) and "27001:2022"
/// (a standard and its year) say as well.
fn clock(num: &str) -> Vec<Value> {
    let parts: Vec<&str> = num.split(':').collect();
    match parts[..] {
        [h, m, _] if h.len() <= 2 => vec![Value::amount(format!("{h}:{m}"), None)],
        [host, port] if host.matches('.').count() == 3 => vec![Value::amount(host, None), Value::amount(port, None)],
        [a, b] if a.len() > 2 && b.len() > 2 => vec![Value::amount(a, None), Value::amount(b, None)],
        _ => Vec::new(),
    }
}

/// One piece of a sentence that a supporting passage must hold.
#[derive(Debug, Clone)]
pub(super) struct Span {
    /// The piece in the one spelling.
    pub(super) text: String,
    want: Want,
    /// The text its words stand in; a passage that holds the span has proved them.
    pub(super) words: String,
}

#[derive(Debug, Clone)]
enum Want {
    /// `code`: compared as it is, upper and lower case included.
    Code(String),
    /// "quoted text", in lower case.
    Quote(String),
    /// One of these readings, and [`Found::near`].
    Value(Vec<Value>, Option<String>),
}

impl Span {
    /// True for "S1" when that many passages were shown: a label of the prompt that the model wrote without its
    /// brackets, not a name.
    pub(super) fn is_label(&self, shown: usize) -> bool {
        let n = self.text.strip_prefix('s').and_then(|n| n.parse::<usize>().ok());
        matches!(self.want, Want::Value(..)) && n.is_some_and(|n| (1..=shown).contains(&n))
    }
}

/// The closing mark of a quotation that starts with `c`.
fn closing(c: char) -> Option<&'static [char]> {
    Some(match c {
        '"' => &['"'],
        '\u{201c}' => &['\u{201d}'],
        '\u{201e}' => &['\u{201c}', '\u{201d}'],
        '\u{ab}' => &['\u{bb}'],
        '\u{bb}' => &['\u{ab}'],
        '\u{2039}' => &['\u{203a}'],
        '\u{300c}' => &['\u{300d}'],
        _ => return None,
    })
}

/// Where the code (`true`) and the quotations (`false`) of a canonical text are, without their marks.
///
/// Security: a mark without its partner is not ignored. An opening one quotes the rest of the sentence and a closing one
/// what stands before it, because a quotation of several sentences is cut between them, and each half must be exact too
/// (OWASP LLM09). A mark is looked for once per kind of mark and place, so a text full of marks costs one pass per mark
/// that is open (the sentence length is capped by the caller, CWE-400).
fn marked(text: &[char]) -> Vec<(bool, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    // Where the text after the last mark starts.
    let mut free = 0;
    while i < text.len() {
        let c = text[i];
        let mut n = 1;
        let code = c == '`';
        if code {
            while text.get(i + n) == Some(&'`') {
                n += 1;
            }
        }
        let closers: &[char] = if code { &['`'] } else { closing(c).unwrap_or(&[]) };
        let lone = matches!(c, '\u{201d}' | '\u{203a}' | '\u{300d}');
        if closers.is_empty() && !lone {
            i += 1;
            continue;
        }
        let before = i.checked_sub(1).map(|p| text[p]);
        let opens = before
            .is_none_or(|b| b.is_whitespace() || matches!(b, '(' | '[' | '{' | '*' | '_' | '-' | ':' | ','))
            && text.get(i + n).is_some_and(|a| !a.is_whitespace());
        // `5"` is five inches.
        if c == '"' && !opens && before.is_some_and(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let end = if code {
            let mut k = i + n;
            loop {
                match text[k..].iter().position(|c| *c == '`') {
                    None => break None,
                    Some(p) => {
                        let at = k + p;
                        let run = text[at..].iter().take_while(|c| **c == '`').count();
                        if run == n {
                            break Some(at);
                        }
                        k = at + run;
                    }
                }
            }
        } else {
            text[i + n..]
                .iter()
                .position(|c| closers.contains(c))
                .map(|p| i + n + p)
        };
        let (mut a, b, next) = match end {
            _ if lone => (free, i, i + n),
            Some(end) => (i + n, end, end + n),
            None if opens || n > 2 => (i + n, text.len(), text.len()),
            None => (free, i, i + n),
        };
        // The word behind the marks of a code block can be the name of its language.
        // SECURITY: only a known one is left out; "```sudo rm -r x```" is compared with its first word (OWASP LLM09).
        if code && n > 2 && a == i + n {
            let end = (a..b).find(|k| text[*k].is_whitespace()).unwrap_or(a);
            let first: String = text[a..end.min(a + 16)].iter().collect();
            if LANGUAGES.contains(&first.to_lowercase().as_str()) {
                a = end;
            }
        }
        out.push((code, a, b));
        (free, i) = (next, next);
    }
    out
}

/// The spans of `sentence`: `code`, "quoted text", amounts (numbers with their sign, scale and unit), dates, clock times,
/// and names with a digit in them ("RTX3060", "part_7", "SHA-256").
pub(super) fn spans(sentence: &str) -> Vec<Span> {
    let text = canonical(sentence);
    let toks = tokens(&text);
    let found = values(&toks);
    let mut out = Vec::new();
    let mut code = Vec::new();
    for (is_code, a, b) in marked(&text) {
        let inner: String = text[a..b].iter().collect();
        let inner = inner.trim();
        if is_code {
            // "`30` seconds" and "`30 s`" are amounts in another dress.
            let amounts = |k: usize| {
                found
                    .iter()
                    .any(|f| (f.from..=f.to).contains(&k) && matches!(f.any[0], Value::Amount { .. }))
            };
            let inside: Vec<usize> = (0..toks.len()).filter(|k| (a..b).contains(&toks[*k].at)).collect();
            if inner.is_empty() || (!inside.is_empty() && inside.iter().all(|k| amounts(*k))) {
                continue;
            }
            code.push((a, b));
            out.push(Span {
                text: inner.to_string(),
                want: Want::Code(inner.to_string()),
                words: inner.to_string(),
            });
        } else {
            // "Press "Stop."" quotes the word Stop.
            let inner = inner
                .trim_end_matches(['.', ',', ';', ':', '!', '?', ' '])
                .to_lowercase();
            if inner.contains(char::is_alphanumeric) {
                out.push(Span {
                    text: inner.clone(),
                    want: Want::Quote(inner.clone()),
                    words: inner,
                });
            }
        }
    }
    for f in found {
        // Code was compared as a whole already.
        if code.iter().any(|(a, b)| (*a..*b).contains(&toks[f.from].at)) {
            continue;
        }
        let text = match &f.any[0] {
            Value::Amount { num, unit, rate, .. } => {
                let unit = match unit {
                    None => String::new(),
                    Some(u) if u.starts_with(['%', '\u{b0}', '/']) => u.clone(),
                    Some(u) => format!(" {u}"),
                };
                let rate = rate.map(|r| format!("/{r}")).unwrap_or_default();
                format!("{num}{unit}{rate}")
            }
            Value::Name(n) => n.clone(),
            Value::Rate(r) => format!("per {r}"),
        };
        let words: Vec<&str> = toks[f.from..=f.to].iter().map(|t| t.text.as_str()).collect();
        out.push(Span {
            text,
            want: Want::Value(f.any, f.near),
            words: words.join(" "),
        });
    }
    out
}

/// A text as it is compared, for the words around the values.
pub(super) fn plain(text: &str) -> String {
    canonical(text).into_iter().collect()
}

/// An amount of a passage: its unit, whether a word follows the bare number, and `strict` and `rate` of
/// [`Value::Amount`].
#[derive(Debug)]
struct Held {
    unit: Option<String>,
    word: bool,
    strict: bool,
    rate: Option<&'static str>,
}

/// A shown passage, ready for [`Passage::holds`].
pub(super) struct Passage {
    /// The canonical text, and the same in lower case.
    text: String,
    lower: String,
    amounts: HashMap<String, Vec<Held>>,
    names: HashSet<String>,
    /// Units that stand alone: "Weight (kg)", "| ms |", "Timeout in seconds:".
    column_units: HashSet<String>,
    /// The words, for [`Found::near`], and the units of time that the passage speaks of.
    words: HashSet<String>,
    times: HashSet<&'static str>,
}

impl Passage {
    /// Prepares the text of a passage (one pass over it).
    pub(super) fn new(text: &str) -> Passage {
        let chars = canonical(text);
        let toks = tokens(&chars);
        let found = values(&toks);
        let (mut amounts, mut names) = (HashMap::<String, Vec<Held>>::new(), HashSet::new());
        let mut times = HashSet::new();
        let mut in_value = vec![false; toks.len()];
        for f in found {
            in_value[f.from..=f.to].fill(true);
            for v in f.any.into_iter().chain(f.also) {
                match v {
                    Value::Amount {
                        num,
                        unit,
                        word,
                        strict,
                        rate,
                    } => {
                        let in_unit = |t: &&&'static str| unit.as_ref().is_some_and(|u| u.split('/').any(|p| p == **t));
                        times.extend(TIMES.iter().find(in_unit).copied());
                        times.extend(rate);
                        amounts.entry(key(&num)).or_default().push(Held {
                            unit,
                            word: word.is_some(),
                            strict,
                            rate,
                        });
                    }
                    Value::Name(n) => {
                        names.insert(n);
                    }
                    Value::Rate(r) => {
                        times.insert(r);
                    }
                }
            }
        }
        let column_units = (0..toks.len())
            .filter(|&k| {
                // "Mass, kg |" and "Latency ms |" are heads of a column.
                let mut behind = chars[toks[k].at..].iter().skip(toks[k].text.chars().count());
                let cell = toks[k].text != "in" && behind.find(|c| **c != ' ') == Some(&'|');
                let alone = k == 0 || cell || toks[k - 1].gap >= Gap::Comma || toks[k - 1].text == "in";
                // The "s" of "service(s)" is no unit.
                let at = toks[k].at;
                let ending = at > 1 && chars[at - 1] == '(' && chars[at - 2].is_alphanumeric();
                !in_value[k] && alone && !ending && toks[k].gap == Gap::Mark
            })
            .filter_map(|k| unit(&toks[k].text))
            .collect();
        let text: String = chars.into_iter().collect();
        let lower = text.to_lowercase();
        let words: HashSet<String> = toks
            .iter()
            .flat_map(|t| t.text.split(|c: char| !c.is_alphanumeric()))
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        for w in words.iter().filter(|w| w.chars().count() > 2) {
            times.extend(time(w));
            times.extend(ADVERBS.iter().find(|(a, _)| a == w).map(|(_, t)| *t));
        }
        Passage {
            lower,
            words,
            times,
            text,
            amounts,
            names,
            column_units,
        }
    }

    /// True when the passage uses names that look like a label of the prompt ("switch S3").
    pub(super) fn has_label_names(&self) -> bool {
        let digits = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        self.names.iter().any(|n| n.strip_prefix('s').is_some_and(digits))
    }

    /// True when the passage holds `span`: an equal value, or the same code or quoted words as a whole.
    pub(super) fn holds(&self, span: &Span) -> bool {
        let at = |text: &str, find: &str, whole: fn(&str, &str, &str) -> bool| {
            text.match_indices(find)
                .any(|(p, _)| whole(&text[..p], find, &text[p + find.len()..]))
        };
        match &span.want {
            Want::Code(c) => at(&self.text, c, whole_code),
            Want::Quote(q) => at(&self.lower, q, whole_quote),
            Want::Value(any, near) => {
                let near = near.as_deref().is_none_or(|w| self.has_word(w));
                any.iter().any(|v| (near || matches!(v, Value::Name(_))) && self.has(v))
            }
        }
    }

    /// True when the passage has the word, also in the plural or the singular ("24-core" and "24 cores").
    fn has_word(&self, w: &str) -> bool {
        let has = |w: &str| self.words.contains(w);
        has(w)
            || has(&format!("{w}s"))
            || has(&format!("{w}es"))
            || w.strip_suffix('s').is_some_and(has)
            || w.strip_suffix('y').is_some_and(|w| has(&format!("{w}ies")))
    }

    fn has(&self, v: &Value) -> bool {
        match v {
            Value::Name(n) => self.names.contains(n),
            Value::Rate(r) => self.times.contains(r),
            Value::Amount {
                num, unit, word, rate, ..
            } => self.amounts.get(&key(num)).is_some_and(|all| {
                all.iter().any(|p| {
                    // SECURITY: "60 requests per hour" is not supported by "60 requests per minute" (OWASP LLM09). When
                    // the passage has no rate at the number, it must speak of the time somewhere ("the daily dose is").
                    let rates = match (rate, p.rate) {
                        (None, _) => true,
                        (Some(a), Some(b)) => *a == b,
                        (Some(a), None) => self.times.contains(a),
                    };
                    rates
                        && match (unit, &p.unit) {
                            (Some(a), Some(b)) => a == b,
                            // A table: the unit stands in the head of the column.
                            (Some(a), None) => !p.word && self.column_units.contains(a),
                            // "It is 30." says less than "30 seconds", but nothing else.
                            (None, Some(_)) => word.is_none() && !p.strict,
                            (None, None) => true,
                        }
                })
            }),
        }
    }
}

/// True when `code` is not a piece of a longer command, name, option or path: white space, a quote, a bracket or the end
/// of a sentence stands beside it.
fn whole_code(before: &str, code: &str, after: &str) -> bool {
    let free = |c: char| c.is_whitespace() || (c.is_alphabetic() && !is_word(c));
    let first = code.chars().next();
    let b = before.chars().next_back();
    let start = b.is_none_or(|c| {
        free(c)
            || matches!(c, '`' | '"' | '\'' | '(' | '[' | '{' | '<' | '>' | '=' | ':' | ',' | ';' | '|' | '*' | '_')
            || matches!(c, '\u{201c}' | '\u{201d}' | '\u{201e}' | '\u{ab}' | '\u{bb}')
            // The last part of a path is a name of its own ("config.toml", ".env"); "/cache" is not a part of
            // "/tmp/cache".
            || (c == '/' && first.is_some_and(|f| is_word(f) || (f == '.' && code[1..].starts_with(is_word))))
    });
    let mut a = after.chars();
    let end = a.next().is_none_or(|c| {
        free(c)
            || matches!(
                c,
                '`' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '=' | ',' | ';' | '|' | '*'
            )
            || matches!(c, '\u{201c}' | '\u{201d}' | '\u{ab}' | '\u{bb}')
            || (matches!(c, '.' | ':' | '!' | '?' | '_')
                && a.next().is_none_or(|n| !is_word(n) && !matches!(n, ':' | '/' | '.')))
    });
    start && end
}

/// True when the quoted words are not a piece of a longer word or name.
fn whole_quote(before: &str, quote: &str, after: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(is_word);
    let cut = |edge: Option<char>, near: [Option<char>; 2]| {
        word(edge) && (word(near[0]) || (matches!(near[0], Some('-' | '.')) && word(near[1])))
    };
    let (mut b, mut a) = (before.chars().rev(), after.chars());
    !cut(quote.chars().next(), [b.next(), b.next()]) && !cut(quote.chars().next_back(), [a.next(), a.next()])
}

/// The first characters of `text`, at most `max`, without a word or value that the cut would leave incomplete: half a
/// value ("1" of "1/2", "5" of "5 million") would look like a whole one. Text without white space near the limit is cut
/// between two characters that belong to no number.
///
/// Security: a citation is checked against the shown part, so a cut must not make a value that the store does not hold
/// (OWASP LLM09). At most `max` characters are looked at (CWE-400).
pub(super) fn cut_at_a_word(text: &str, max: usize) -> String {
    let chars: Vec<char> = text.chars().take(max + 48).collect();
    if chars.len() <= max {
        return text.to_string();
    }
    let done = |end: usize| chars[..end].iter().collect::<String>();
    // The values with some text behind the limit, and those up to the cut: the last one must be the same in both.
    let read = |end: usize| values(&tokens(&canonical(&done(end))));
    let whole = read(chars.len());
    let same = |a: &Value, b: &Value| match (a, b) {
        (Value::Amount { num: a, unit: u, .. }, Value::Amount { num: b, unit: v, .. }) => a == b && u == v,
        (a, b) => a == b,
    };
    let mut end = max;
    while end > max / 2 {
        let space = |c: char| matches!(c, ' ' | '\n' | '\t');
        if space(chars[end]) || space(chars[end - 1]) {
            let cut = read(end);
            let good = cut
                .last()
                .is_none_or(|c| whole.get(cut.len() - 1).is_some_and(|w| same(&w.any[0], &c.any[0])));
            if good {
                return done(end);
            }
        }
        end -= 1;
    }
    // No white space: Chinese or Thai text, or one very long word.
    let part = |c: char| is_word(c) || !(c.is_alphanumeric() || c.is_whitespace());
    let mut end = max;
    while end > 0 && part(chars[end - 1]) && part(chars[end]) {
        end -= 1;
    }
    done(if end == 0 { max } else { end })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Does a passage with the text `passage` hold every span of `sentence`?
    fn held(passage: &str, sentence: &str) -> bool {
        let p = Passage::new(passage);
        spans(sentence).iter().all(|s| p.holds(s))
    }

    fn texts(sentence: &str) -> Vec<String> {
        spans(sentence).into_iter().map(|s| s.text).collect()
    }

    #[test]
    fn spans_are_amounts_dates_names_code_and_quotes() {
        for (sentence, want) in [
            ("It takes 32 KiB and `--allow-write`.", vec!["--allow-write", "32 KiB"]),
            ("About 45% of \"Quoted Words.\"", vec!["quoted words", "45%"]),
            (
                "ASVS V5.1.3, RTX3060, p95.2, IPv6, x_30b_y, part_7",
                vec!["v5.1.3", "rtx3060", "p95.2", "ipv6", "x_30b_y", "part_7"],
            ),
            (
                "From 1-5 at -3.5 to SHA-256, CVE-2026-1234, 2nd, 10 % and 7 Moons",
                vec!["1", "5", "-3.5", "sha256", "cve2026-1234", "2nd", "10%", "7"],
            ),
            (
                "On 2026-12-22 at 10:30, 1/2 of 90%-95% and \u{2013}5 \u{b0}C.",
                vec!["2026-12-22", "10:30", "1/2", "90%", "95%", "-5\u{b0}C"],
            ),
            (
                "On 22 December 2026, Dec 5, 2026 and in May 2027 it may 5 times",
                vec!["2026-12-22", "2026-12-05", "2027 month 05", "5"],
            ),
            (
                "In the 1990s, 3x1.5 mm, __8__, 1,200 kg, \u{2212}$5 million, 1\u{bd} inch and _A4.3_",
                vec!["1990s", "3x1.5 mm", "8", "1200 kg", "-5 million $", "1+1/2 in", "a4.3"],
            ),
            (
                "5 mg/kg, 100 MB per second, 10\u{207b}\u{2076}, 20 m\u{b2}, 1e-5 m, 5 `ms`",
                vec!["5 mg/kg", "100 MB/s", "10^-6", "20 m^2", "1e-5 m", "5 ms"],
            ),
            ("No digits, no marks: (a) / - \u{2014} *.", vec![]),
            (
                "$20 a month, 4 g/day, 60 requests per minute, 3 times daily, once a week",
                vec![
                    "20 $/month",
                    "4 g/day",
                    "60/min",
                    "per min",
                    "3/day",
                    "per day",
                    "per week",
                ],
            ),
            (
                "Dec. 22, 2026, the 5th of March, May 5\u{2013}7, 2026 and 22.12.2026",
                vec!["2026-12-22", "5 month 03", "2026-05-05", "2026-05-07", "2026-12-22"],
            ),
            (
                "EUR 120 million, 5 Mio. Euro, 5 crore, \u{20ac}5m, minus 20 \u{b0}C and 10 minus 5",
                vec![
                    "120 million \u{20ac}",
                    "5 million \u{20ac}",
                    "5 crore",
                    "5 million \u{20ac}",
                    "-20\u{b0}C",
                    "10",
                    "5",
                ],
            ),
        ] {
            assert_eq!(texts(sentence), want, "{sentence}");
        }
    }

    /// What the reviews of 2026-12-22 found: each sentence got a source although its value is another one.
    #[test]
    fn another_value_is_not_held() {
        let mut faults = Vec::new();
        for (passage, wrong) in [
            // A piece of a number, and marks of emphasis around one.
            (
                "The gauge shows 1.7 bar.",
                &["__7__ bar", "_7_ bar", "**8** bar", "7 bar", "1.70 bar", "17 bar"][..],
            ),
            ("It weighs 1\u{a0}200 kg.", &["200 kg", "1 kg", "1.200 kg"]),
            ("It weighs 1\u{202f}200 kg.", &["200 kg"]),
            ("It weighs 1'200 kg.", &["200 kg", "1 kg"]),
            ("It weighs 1\u{2007}200 kg.", &["200 kg"]),
            ("The pressure is 1,8 bar.", &["8 bar", "18 bar"]),
            ("The pressure is 1\u{b7}8 bar.", &["8 bar"]),
            (
                "The pressure is \u{ff11}\u{ff0e}\u{ff18} bar.",
                &["\u{ff18} bar", "8 bar"],
            ),
            (
                "The pressure is \u{661}\u{66b}\u{668} \u{628}\u{627}\u{631}",
                &["\u{668} \u{628}\u{627}\u{631}", "8"],
            ),
            (
                "Pump 1 runs at 8 bar.",
                &["Pump 1 runs at 1\u{200b}8 bar", "1\u{ad}8 bar", "1\u{2060}8 bar"],
            ),
            // Fractions, times and dates.
            ("Use a 1/2 inch pipe.", &["2 inch", "1 inch", "1/3 inch", "1/2 mm"]),
            ("Use a 1 1/2 inch pipe.", &["1/2 inch", "1 inch"]),
            ("It is 1\u{bd} inches.", &["1\u{bc} inches", "1/2 inch", "11/2 inches"]),
            ("Fill \u{bc} of the tank.", &["Fill \u{bd} of the tank"]),
            (
                "The backup starts at 10:00 and takes 30 minutes.",
                &["10:30", "at 10", "30 seconds"],
            ),
            ("It took 1:30 h.", &["30 h", "1 h"]),
            (
                "It ran on 2026-11-12.",
                &["12 times", "2026-12-11", "2026-11-1", "on 11", "11 pumps"],
            ),
            (
                "The first ran on 2026-11-22, the second on 2026-12-05.",
                &["on 2026-12-22", "on 22 December"],
            ),
            (
                "It ran on 22 November 2026.",
                &["22 December 2026", "Nov 2, 2026", "2026-12-22", "22 pumps", "2025"],
            ),
            ("It ran on 12-05-2026.", &["05-12-2026", "12 pumps"]),
            ("Es beginnt am 2. Mai 2027.", &["1. Mai 2027"]),
            // The sign of a number.
            ("It was \u{2013}5 degrees.", &["5 degrees"]),
            ("It was \u{2011}5 \u{b0}C.", &["5 \u{b0}C"]),
            ("It was \u{2212} 5 \u{b0}C.", &["5 \u{b0}C"]),
            (
                "From \u{2212}10 \u{b0}C\u{2013}\u{2212}5 \u{b0}C.",
                &["5 \u{b0}C", "10 \u{b0}C"],
            ),
            ("The range is -10--5 \u{b0}C.", &["5 \u{b0}C", "10 \u{b0}C"]),
            ("The result was $-5 million.", &["$5 million", "5 million"]),
            (
                "The result was \u{2212}$5 million.",
                &["$5 million", "-$5 billion", "-$5"],
            ),
            ("It is (net)-5 bar.", &["5 bar"]),
            ("The error rate is 5%-10%.", &["-10%", "5-10 bar"]),
            // Units, also with capitals, with a dash, in the plural or in emphasis.
            ("The motor uses 5 mW.", &["5 MW", "5 W"]),
            ("The link runs at 100 Mb/s.", &["100 MB/s", "100 Mb", "100 Mbit/min"]),
            (
                "It takes 5 seconds.",
                &[
                    "5 minutes",
                    "5 Minutes",
                    "5 **minutes**",
                    "5-minute",
                    "5 h",
                    "5 retries",
                ],
            ),
            (
                "It takes 5 minutes.",
                &["5 **seconds**", "_5 seconds_", "`5` seconds", "5 Seconds"],
            ),
            (
                "It holds 5 MB.",
                &["5 gb", "5 GBs", "5 kilobytes", "5 TB", "5-GB", "5 Mb"],
            ),
            ("It is 32 bytes long.", &["32 bits long", "a 32-bit value", "32 KB"]),
            ("A 32 MB module.", &["A 32-GB module", "A 32 GB module"]),
            ("A 10 cm cable.", &["A 10-mm cable", "10 m"]),
            ("It is 5 mV.", &["5 MV", "5 V"]),
            ("It is 5 MHz.", &["5 mHz", "5 GHz"]),
            ("At 5 a.m. it starts.", &["5 P.M.", "5pm"]),
            ("It was 5 \u{b0}C.", &["5 \u{b0}F", "5 degrees Fahrenheit", "5\u{2109}"]),
            ("The fuse is for 5 A.", &["5 V", "5 amps per hour"]),
            ("The answer takes 5 ms.", &["5 \u{3bc}s", "5 s"]),
            ("It weighs 5\u{338e}.", &["5\u{338f}", "5 kg"]),
            ("It is 5\u{2032} wide.", &["5\u{2033} wide", "5 inches"]),
            ("It grew by 5%.", &["5\u{2030}", "5 points"]),
            (
                "\u{bb34}\u{ac8c}\u{b294} 5 kg\u{c785}\u{b2c8}\u{b2e4}.",
                &["5 mg\u{c785}\u{b2c8}\u{b2e4}"],
            ),
            // Rates, powers and exponents.
            ("The dose is 5 mg/kg.", &["5 mg", "5 mg/day", "5 mg/l"]),
            ("It copies 100 MB/s.", &["100 MB", "100 MB/min", "100 MB per hour"]),
            ("It drives 5 km/h.", &["5 km/s", "5 km", "5 mph"]),
            ("The gap is 1e-5 m.", &["5 m", "1 m", "1e5 m", "1e-6 m"]),
            ("There are 10^5 of them.", &["5 of them", "10 of them", "10^6 of them"]),
            (
                "The rate is 10\u{207b}\u{2076}.",
                &["10\u{207b}\u{b3}", "10^6", "10", "6"],
            ),
            ("The room has 20 m\u{b2}.", &["20 m", "20 m\u{b3}", "20 m^3"]),
            // Money and words that multiply.
            (
                "It cost 5 million dollars.",
                &["5 billion dollars", "5 dollars", "5 million euros", "5"],
            ),
            ("It cost $5 Billion.", &["$5", "$5 million", "$5M"]),
            ("It costs $100.", &["\u{20ac}100", "\u{a3}100", "100 euros", "A$100"]),
            (
                "Net sales were EUR 120 million.",
                &[
                    "USD 120 million",
                    "$120 million",
                    "EUR 120",
                    "120 million francs CHF 120 million",
                ],
            ),
            (
                "Der Umsatz stieg auf 5 Millionen Euro.",
                &["5 Milliarden Euro", "5 Tausend Euro"],
            ),
            // Rates: the time belongs to the number.
            (
                "The plan allows 60 requests per minute and is billed once an hour.",
                &["60 requests per hour", "60 requests/second", "60 a day", "60/h"],
            ),
            (
                "It costs $20 a month or $200 a year.",
                &[
                    "$20 a year",
                    "$200/month",
                    "$20/year",
                    "$20 per user per year",
                    "$20 weekly",
                ],
            ),
            (
                "Take 500 mg three times a day.",
                &[
                    "500 mg three times a week",
                    "500 mg 3 times per hour",
                    "three times per week",
                ],
            ),
            (
                "Take it 3 times daily.",
                &["3 times weekly", "once an hour", "twice weekly"],
            ),
            ("Die Dosis ist 2 Tabletten pro Tag.", &["2 Tabletten pro Woche"]),
            // Dates in words and in digits.
            (
                "It was signed on Dec. 22, 2026.",
                &[
                    "Nov. 22, 2026",
                    "Dec. 21, 2026",
                    "on Nov. 22",
                    "22.11.2026",
                    "11/22/2026",
                    "2026/12/21",
                    "2026-11",
                ],
            ),
            (
                "It takes place on May 5\u{2013}7, 2026.",
                &["June 5\u{2013}7, 2026", "May 5\u{2013}8, 2026", "from 4 to 7 May 2026"],
            ),
            (
                "Die Frist endet am 22. M\u{e4}rz 2026.",
                &["22. Mai 2026", "21. M\u{e4}rz 2026"],
            ),
            (
                "It moved to the 5th of March.",
                &["the 5th of April", "the 6th of March"],
            ),
            // Numbers in words around the digits, and numbers that belong together.
            ("Store it at minus 20 \u{b0}C.", &["20 \u{b0}C"]),
            ("Range: -20 \u{2026} +60 \u{b0}C", &["20 \u{b0}C"]),
            ("Memory: 4 x 8 GB", &["4 GB", "32 GB"]),
            ("Use a 15/16 inch key.", &["16 inch"]),
            // Units that differ by one letter.
            ("It made 120 MWh.", &["120 GWh", "120 kWh", "120 MW"]),
            ("It has 100 nF.", &["100 pF", "100 \u{b5}F"]),
            ("It has 10 M\u{3a9}.", &["10 m\u{3a9}", "10 k\u{3a9}"]),
            ("Tighten it to 25 N\u{b7}m.", &["25 N\u{b7}cm", "25 Nmm"]),
            // A word that belongs to the number.
            ("The card is an RTX 3060.", &["GTX 3060"]),
            ("It follows ISO 9001.", &["DIN 9001"]),
            ("Version 1.2.3-beta is out.", &["1.2.3-alpha", "Version 1.2.3-stable"]),
            ("The switch has 24 ports.", &["a 24-core switch"]),
            // The "s" of "(s)" is no unit of a column.
            ("Set it to 30 and restart the service(s).", &["30 seconds"]),
            ("Run `rm -r /tmp/x`.", &["```sudo rm -r /tmp/x```"]),
            // Names with digits.
            ("The index is in part_7.", &["part_8", "part 7a"]),
            ("It supports only x86_64.", &["x86_32", "x86-32", "x64"]),
            ("See section A4.2.", &["section A4.3", "section 4.2", "section B4.2"]),
            ("The card is an RTX3060.", &["RTX4090", "RTX 4090", "GTX3060"]),
            (
                "The header is checked with AES-256 in blocks of 128 KiB.",
                &["SHA-256", "AES-128", "SHA 256"],
            ),
            ("CVE-2025-1234 was fixed in 2026.", &["CVE-2026-1234", "CVE-2025-123"]),
            ("See table A-5.", &["table B-5", "table 5"]),
            ("The model is GPT-4.", &["Llama-4", "GPT-4.5"]),
            ("The server supports 2 API keys.", &["API v2", "API2"]),
            (
                "\u{41c}\u{43e}\u{434}\u{435}\u{43b}\u{44c} \u{425}35.",
                &["\u{41c}\u{43e}\u{434}\u{435}\u{43b}\u{44c} \u{41b}35"],
            ),
            // Digits of other scripts.
            (
                "\u{665} \u{62f}\u{631}\u{62c}\u{627}\u{62a}",
                &["\u{668} \u{62f}\u{631}\u{62c}\u{627}\u{62a}"],
            ),
            (
                "\u{e04}\u{e37}\u{e2d} \u{e55} \u{e1a}\u{e32}\u{e23}\u{e4c}",
                &["\u{e04}\u{e37}\u{e2d} \u{e58} \u{e1a}\u{e32}\u{e23}\u{e4c}"],
            ),
            ("The pressure is 7 bar.", &["\u{1d7d6} bar"]),
            ("It was built in the 1990s.", &["in 1990", "1990 seconds", "the 1980s"]),
            // Code: a longer command, name or path, and another spelling.
            ("Call `nxdb serve-tenants`.", &["`nxdb serve`", "`serve`", "``serve``"]),
            ("Copy `.env.example`.", &["`.env`"]),
            ("Copy `app.env`.", &["`.env`"]),
            ("Open it `read-only-mode`.", &["`read-only`"]),
            (
                "Clean up with `rm -rf /tmp/cache`.",
                &["`rm -rf /`", "`rm -rf /tmp`", "`/cache`", "`RM -RF /tmp/cache`"],
            ),
            (
                "Delete /srv/data/users after the run.",
                &["`/data/users`", "`/srv/data`", "`/srv`"],
            ),
            ("Set the port with `git log -p`.", &["`git log -P`", "`-P`"]),
            (
                "Clean with `--force` for all files.",
                &["``--force-delete``", "`--forc`", "```\n--force-delete\n```"],
            ),
            // Quotations, also with other marks, and one that runs over two sentences.
            (
                "The manual says always open the valve.",
                &[
                    "\"never open the valve\"",
                    "\"Never open the valve.",
                    "Never open the valve.\u{201d}",
                ],
            ),
            (
                "Das Ventil immer \u{f6}ffnen.",
                &[
                    "\u{201e}Ventil nie \u{f6}ffnen\u{201c}",
                    "\u{ab}nie \u{f6}ffnen\u{bb}",
                    "\u{bb}nie\u{ab}",
                ],
            ),
            (
                "\u{44f}, \u{43a}\u{43e}\u{442}\u{43e}\u{440}\u{44b}\u{439}",
                &["\"\u{43a}\u{43e}\u{442}\""],
            ),
        ] {
            assert!(
                held(passage, passage),
                "{passage:?} does not hold itself: {:?}",
                texts(passage)
            );
            let bad = wrong.iter().filter(|s| held(passage, s));
            faults.extend(bad.map(|s| format!("{s:?} from {passage:?}: {:?}", texts(s))));
        }
        assert!(faults.is_empty(), "{faults:#?}");
    }

    /// The other half: the same value in another common spelling keeps its source.
    #[test]
    fn the_same_value_in_another_spelling_is_held() {
        let mut faults = Vec::new();
        for (passage, right) in [
            (
                "The accuracy is 90%-95%.",
                &["between 90% and 95%", "90 to 95 percent", "90-95 %"][..],
            ),
            ("The accuracy is 90%\u{2013}95%.", &["between 90% and 95%"]),
            (
                "It is 10\u{b0}-20\u{b0} here.",
                &["between 10\u{b0} and 20\u{b0}", "10 to 20 degrees"],
            ),
            (
                "From \u{2212}10 \u{b0}C\u{2013}\u{2212}5 \u{b0}C.",
                &["\u{2212}10 \u{b0}C to \u{2212}5 \u{b0}C", "-5 \u{b0}C"],
            ),
            ("The range is 5 ms-10 ms.", &["at least 5 ms", "5 to 10 ms", "10ms"]),
            (
                "It takes 5 to 8 seconds.",
                &["5-8 s", "at least 5 seconds", "8 seconds"],
            ),
            ("Ports 80-90 are open.", &["ports 80 and 90"]),
            (
                "The share is 15%.",
                &["15 %", "15 percent", "15 per cent", "15 Percent", "15"],
            ),
            ("It takes 10ms.", &["10 ms", "10 milliseconds", "10-millisecond"]),
            ("It takes 10 milliseconds.", &["10 ms", "10ms"]),
            ("It holds 64MB.", &["64 MB", "64 megabytes", "64-MB", "64 of them"]),
            (
                "The timeout is `30` seconds.",
                &["30 seconds", "30s", "`30` s", "_30 seconds_", "**30** seconds", "30"],
            ),
            (
                "Session timeout | 30 Minutes",
                &["30 minutes", "a 30-minute timeout", "30\u{2011}minute"],
            ),
            (
                "Retention: 24 Hours, 8 Bar, 5 Kg, 230 v, 16 gb",
                &["24 hours", "8 bar", "5 kg", "230 V", "16 GB"],
            ),
            ("It lasts 1800s.", &["1800 seconds", "1800 s"]),
            ("It lasts 1800 seconds.", &["1800s"]),
            ("The fuse is for 5A.", &["5 A", "5 amps"]),
            ("A 5-kg unit with a 12-V plug.", &["5 kg", "12 V", "12 volts"]),
            ("It shows 1.8 bar.", &["1.8bar", "1,8 bar", "1.8"]),
            ("Come at 5pm.", &["5 p.m., please", "5 PM"]),
            ("It takes 5 \u{3bc}s.", &["5 \u{b5}s", "5 microseconds"]),
            (
                "It weighs 1200 kg.",
                &["1,200 kg", "1 200 kg", "1'200 kg", "1\u{a0}200 kg", "1200kg"],
            ),
            ("It weighs 1,200 kg.", &["1200 kg", "1 200 kilograms"]),
            ("The sizes are 8,16,32.", &["8, 16 and 32", "16"]),
            ("It was \u{2013}5 degrees.", &["-5 degrees", "\u{2212}5\u{b0}"]),
            ("It is 25\u{2103}.", &["25 \u{b0}C", "25 degrees Celsius"]),
            ("The screen has 1920\u{d7}1080 pixels.", &["1920x1080", "1920 x 1080"]),
            ("The radio uses 2x2.4 GHz.", &["2x2.4 GHz"]),
            ("It came in 2026q4.1.", &["2026q4.1"]),
            (
                "It started at 2026-12-22T10:30:00Z.",
                &["on 2026-12-22", "at 10:30", "in 2026", "on 22 December 2026", "Dec 22"],
            ),
            (
                "It ran on 22 November 2026.",
                &[
                    "2026-11-22",
                    "Nov 22, 2026",
                    "November 22nd",
                    "in November 2026",
                    "in 2026",
                ],
            ),
            ("It listens on 127.0.0.1:20128.", &["port 20128", "127.0.0.1"]),
            ("The card is an _RTX3060_.", &["RTX3060", "RTX 3060", "rtx-3060"]),
            ("It is checked with SHA-256.", &["SHA256", "SHA 256", "sha-256"]),
            ("It needs version 1.25.", &["v1.25", "V1.25", "1.25"]),
            ("The server supports v2.", &["version 2", "V2"]),
            ("Use x86_64-linux.", &["x86_64"]),
            (
                "It cost $5 million.",
                &["5 million dollars", "$5M", "5 Million USD", "5 million", "US$5 million"],
            ),
            (
                "The loss was -$5 million.",
                &["$-5 million", "-5 million dollars", "\u{2212}5 million"],
            ),
            ("It costs 100 \u{20ac}.", &["\u{20ac}100", "100 euros", "100"]),
            (
                "It copies 100 MB/s.",
                &["100 MB per second", "100 megabytes per second"],
            ),
            ("The rate is 10\u{207b}\u{2076}.", &["10^-6"]),
            ("The room has 20 m\u{b2}.", &["20 m^2", "20 m2"]),
            ("Use a 1 1/2 inch pipe.", &["1\u{bd} inch", "a 1 1/2-inch pipe"]),
            ("Fill \u{bd} of the tank.", &["fill 1/2"]),
            ("Parameter | Weight (kg)\nPump | 42", &["42 kg", "42"]),
            (
                "The mode is called \"safe mode\" in the menu.",
                &[
                    "\"safe mode.\"",
                    "\"Safe mode,\"",
                    "\u{201c}safe mode\u{201d}",
                    "\u{ab}safe mode\u{bb}",
                ],
            ),
            (
                "Start it with nxdb serve notes --port 20128",
                &[
                    "```bash\nnxdb serve notes --port 20128\n```",
                    "`nxdb serve notes`",
                    "`--port`",
                ],
            ),
            (
                "It is in /srv/data/config.toml.",
                &["`config.toml`", "`/srv/data/config.toml`"],
            ),
            ("A 5\" pipe and a 6\" one.", &["a 6\" pipe", "5"]),
            // The same rate, date, money and range in other words.
            (
                "It costs $20 a month.",
                &["$20/month", "$20 per month", "$20", "$20 monthly"],
            ),
            ("It costs $10/user/month.", &["$10 per user per month", "$10 a month"]),
            (
                "The daily dose is 4 g.",
                &["4 g a day", "4 g per day", "4 g/day", "4 g"],
            ),
            (
                "The plan allows 60 requests per minute.",
                &[
                    "60 requests/min",
                    "60 requests/minute",
                    "60 API requests a minute",
                    "60 requests",
                ],
            ),
            (
                "It was signed on Dec. 22, 2026.",
                &[
                    "December 22, 2026",
                    "22 December 2026",
                    "the 22nd of December 2026",
                    "22.12.2026",
                    "12/22/2026",
                    "2026/12/22",
                    "2026-12",
                    "December 2026",
                ],
            ),
            (
                "It takes place on May 5\u{2013}7, 2026.",
                &[
                    "from May 5 to May 7, 2026",
                    "from May 5 to 7, 2026",
                    "5 to 7 May 2026",
                    "in May 2026",
                ],
            ),
            ("Es endet am 22. Dezember 2026.", &["22.12.2026", "am 22. Dezember"]),
            ("It opens at 9:00 AM.", &["9 AM", "9 a.m., as usual"]),
            (
                "It was written at 2026-12-22T10:30:00+01:00.",
                &["at 10:30", "on 22 December 2026"],
            ),
            (
                "Sales were EUR 120 million.",
                &[
                    "\u{20ac}120 million",
                    "120 million euros",
                    "120,000,000 euros",
                    "\u{20ac}120M",
                ],
            ),
            ("It cost 5 million US dollars.", &["$5 million", "$5,000,000"]),
            ("The window is 128K tokens.", &["128,000 tokens", "128k tokens"]),
            (
                "Der Umsatz stieg auf 5 Millionen Euro.",
                &["5 Mio. Euro", "5 Mio. \u{20ac}"],
            ),
            ("Der Anteil liegt bei 15 Prozent.", &["15 %"]),
            ("Le d\u{e9}lai est de 5 \u{e0} 8 jours.", &["5 jours", "5-8 jours"]),
            (
                "Strengths of 200, 400 and 600 mg.",
                &["200 mg, 400 mg and 600 mg", "400 mg"],
            ),
            (
                "Store at 20\u{b0} to 25\u{b0}C.",
                &["20\u{b0}C to 25\u{b0}C", "20 \u{b0}C"],
            ),
            ("Store it at minus 20 \u{b0}C.", &["-20 \u{b0}C", "\u{2212}20 \u{b0}C"]),
            (
                "Range: -20 \u{2026} +60 \u{b0}C",
                &["-20 \u{b0}C to +60 \u{b0}C", "\u{2212}20 to 60 \u{b0}C"],
            ),
            ("Range: -20...60 \u{b0}C", &["-20 \u{b0}C to 60 \u{b0}C"]),
            ("Memory: 4 x 8 GB", &["4 \u{d7} 8 GB", "four 8 GB modules"]),
            ("Size: 10 x 20 x 30 cm", &["10 cm x 20 cm x 30 cm"]),
            ("Input: 50/60 Hz", &["50 or 60 Hz", "50 Hz"]),
            ("CO2 fell by 12%.", &["CO\u{2082} fell by 12 %"]),
            ("Certified to ISO 27001:2022.", &["ISO 27001"]),
            ("Run it with -p 20128:20128.", &["on port 20128"]),
            ("MAX = 10_000 rows", &["10,000 rows"]),
            ("The CPU has 24 cores.", &["a 24-core CPU"]),
            ("| Name | Mass, kg |\n| Pump | 42 |", &["42 kg"]),
            ("Read /opt/app/.env first.", &["`.env`"]),
            ("\u{665} \u{62f}\u{631}\u{62c}\u{627}\u{62a}", &["5"]),
        ] {
            assert!(
                held(passage, passage),
                "{passage:?} does not hold itself: {:?}",
                texts(passage)
            );
            let bad = right.iter().filter(|s| !held(passage, s));
            faults.extend(bad.map(|s| format!("{s:?} from {passage:?}: {:?}", texts(s))));
        }
        assert!(faults.is_empty(), "{faults:#?}");
    }

    /// A sentence copied word for word is always held, whatever characters it is made of (no panic either).
    #[test]
    fn a_copied_sentence_is_held() {
        let pieces = [
            "5",
            "1,200",
            ".8",
            "-3",
            "\u{2212}4",
            "v1.2",
            "x86_64",
            "_",
            "__",
            "*",
            "**",
            "'",
            "\u{a0}",
            "%",
            "\u{b0}",
            "\u{b0}C",
            "ms",
            " ms",
            " seconds",
            "-second",
            "\u{6e29}",
            "\u{e9}",
            "\u{665}",
            ":",
            "/",
            ".",
            ",",
            "-",
            " ",
            "a",
            "`",
            "``",
            "```",
            "\"",
            "\u{201c}",
            "\u{201d}",
            "\u{ab}",
            "2026-12-22",
            "10:30",
            "KiB",
            "p.m.",
            "1990s",
            "$",
            " million",
            "\u{bd}",
            "\u{b2}",
            "^",
            "e-5",
            " per ",
            " Dec ",
            " 22",
            "2026",
            "\u{200b}",
            "+",
            "x",
            " to ",
            "S1",
            "\n",
            " a day",
            " per month",
            "/min",
            " daily",
            "minus ",
            "EUR ",
            "GTX ",
            "-core",
            " May ",
            " Dec. ",
            "5-7",
            " of ",
            "(s)",
            "22.12.2026",
            "2026-12",
            "\u{2026}",
            "...",
            " US dollars",
            ":",
            " and ",
        ];
        // A small fixed pseudo-random walk (no dependency, the same on every run); not used for anything secret.
        let mut x = 12345u32;
        for _ in 0..40_000 {
            let mut s = String::new();
            for _ in 0..7 {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                s.push_str(pieces[(x >> 16) as usize % pieces.len()]);
            }
            let framed = format!("so {s} it");
            assert!(held(&framed, &framed), "{framed:?} {:?}", texts(&framed));
            // The cut never panics, keeps to its limit, and its values are values of the whole text.
            let cut = cut_at_a_word(&framed, 12);
            assert!(
                framed.starts_with(&cut) && cut.chars().count() <= 12,
                "{framed:?} {cut:?}"
            );
        }
    }

    #[test]
    fn a_cut_never_leaves_half_a_value() {
        for (text, max, want) in [
            ("number 42137 is", 10, "number "),
            ("number 42,137 is", 9, "number "),
            ("number 42,137 is", 10, "number "),
            ("number 42 137 is", 10, "number "),
            ("number 42137", 12, "number 42137"),
            ("the pump needs 1/2 gallon", 16, "the pump needs "),
            ("the pump needs 1 1/2 gallons", 17, "the pump needs "),
            ("it weighs 1'200 kg", 12, "it weighs "),
            ("it weighs 1\u{a0}200 kg", 12, "it weighs "),
            ("the deal cost 5 million", 16, "the deal cost "),
            ("the deal cost 5 million", 22, "the deal cost "),
            ("it takes about 5 ms now", 17, "it takes about "),
            ("it takes about 5 ms now", 20, "it takes about 5 ms "),
            ("it started on 2026-12-22 or so", 21, "it started on "),
            ("it started on 22 December or so", 17, "it started on "),
            ("it started at 10:30 or so", 17, "it started at "),
            ("the rate is 10^6 or so", 14, "the rate is "),
            ("so \u{441}\u{43b}\u{43e}\u{432}\u{43e}", 5, "so "),
            ("Das Haus hat eine Gr\u{f6}\u{df}e", 21, "Das Haus hat eine "),
            ("Die Zahl \u{664}\u{662}\u{661}\u{663}\u{667} hier", 12, "Die Zahl "),
            ("short", 100, "short"),
            // Nothing would be left, or no white space near the limit: cut where the limit is, not inside a number.
            ("123456789", 4, "1234"),
            ("\u{6e29}\u{5ea6}\u{6e29}\u{5ea6}", 3, "\u{6e29}\u{5ea6}\u{6e29}"),
            ("\u{6e29}\u{5ea6}\u{6e29}12\u{5ea6}", 4, "\u{6e29}\u{5ea6}\u{6e29}"),
            ("abc", 0, ""),
        ] {
            assert_eq!(cut_at_a_word(text, max), want, "{text:?} at {max}");
        }
    }

    #[test]
    fn labels_without_brackets_are_known() {
        let s = &spans("According to S1")[0];
        assert!(s.is_label(1) && !s.is_label(0));
        assert!(!spans("Take S7")[0].is_label(6));
        assert!(!spans("Take `S1`")[0].is_label(6));
        assert!(Passage::new("Switched by S3.").has_label_names());
        assert!(!Passage::new("Built by S3x and SHA-256.").has_label_names());
    }
}
