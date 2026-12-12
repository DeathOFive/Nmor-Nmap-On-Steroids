//! Aggregate reports only. Never render strings obtained from a source document.
use crate::{Check, ensure, json::parse};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::{Value, json};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "Nmor • offline report
  nmor --report FILE [--compare SECOND_FILE] [--format text|json|csv|html] [-o NEW_FILE]
  Accepts Nmap XML and Nmor 1.0 JSON or JSONL. With two files, changes are second minus first.
  Output contains aggregate totals only. Existing output files are never replaced.";
const LIMIT: u64 = 16 * 1024 * 1024;
const MAX: u64 = 9_007_199_254_740_991;
const KEYS: [&str; 7] = [
    "total",
    "elapsed_ms",
    "up",
    "down",
    "responded",
    "no_tcp_response",
    "assumed_up",
];
const LABELS: [&str; 7] = [
    "Total hosts",
    "Elapsed (ms)",
    "Up",
    "Down",
    "Responded",
    "No TCP response",
    "Assumed up",
];
const NOTE: &str = "Totals alone cannot establish identical scope. Elapsed time depends on settings and conditions.";
const CROSS: &str = "Nmap up/down and Nmor response categories use different definitions. Only totals and elapsed time are compared.";
#[derive(Debug)]
struct Report {
    kind: &'static str,
    values: [Option<u64>; 7],
}
impl Report {
    fn nmor(&self) -> bool {
        self.kind != "Nmap XML"
    }
    fn export(&self) -> Value {
        let mut v = json!({"source":self.kind});
        for (k, x) in KEYS.iter().zip(self.values) {
            v[*k] = json!(x);
        }
        v
    }
}

fn one<'a, 'i>(parent: Node<'a, 'i>, tag: &str) -> Check<Node<'a, 'i>> {
    let mut found = parent.children().filter(|n| n.has_tag_name(tag));
    let n = found.next().ok_or("missing Nmap summary element")?;
    ensure(found.next().is_none(), "duplicate Nmap summary element")?;
    Ok(n)
}
fn xml(s: &str) -> Check<Report> {
    let opts = ParsingOptions {
        // Nmap commonly writes an empty doctype. Never accept external IDs or entity declarations.
        allow_dtd: s
            .match_indices("<!DOCTYPE")
            .all(|(i, _)| s[i..].starts_with("<!DOCTYPE nmaprun>")),
        nodes_limit: 250_000,
        ..Default::default()
    };
    let doc = Document::parse_with_options(s, opts).map_err(|_| "invalid or unsupported XML")?;
    let root = doc.root_element();
    ensure(
        root.has_tag_name("nmaprun") && root.attribute("scanner") == Some("nmap"),
        "expected Nmap XML",
    )?;
    let stats = one(root, "runstats")?;
    let done = one(stats, "finished")?;
    ensure(
        matches!(done.attribute("exit"), None | Some("success")),
        "unsuccessful Nmap report",
    )?;
    let elapsed = done
        .attribute("elapsed")
        .ok_or("missing elapsed time")?
        .parse::<f64>()
        .map_err(|_| "invalid elapsed time")?
        * 1000.;
    ensure(
        (0.0..=MAX as f64).contains(&elapsed),
        "invalid elapsed time",
    )?;
    let h = one(stats, "hosts")?;
    let read = |k: &str| -> Check<u64> {
        let a = h
            .attribute(k)
            .or_else(|| if k != "total" { Some("0") } else { None })
            .ok_or("missing host total")?;
        a.parse::<u64>()
            .ok()
            .filter(|&x| x <= MAX)
            .ok_or("invalid host count".into())
    };
    let (total, up, down) = (read("total")?, read("up")?, read("down")?);
    ensure(up + down == total, "Nmap host counts do not add up")?;
    Ok(Report {
        kind: "Nmap XML",
        values: [
            Some(total),
            Some(elapsed.round() as u64),
            Some(up),
            Some(down),
            None,
            None,
            None,
        ],
    })
}

#[derive(Default)]
struct Counts {
    responded: u64,
    silent: u64,
    assumed: u64,
    scanned: u64,
}
impl Counts {
    fn host(&mut self, h: &Value) -> Check<()> {
        ensure(h["event"] == "host", "expected host record")?;
        match h["discovery"].as_str() {
            Some("responded") => self.responded += 1,
            Some("no_tcp_response") => self.silent += 1,
            Some("assumed_up") => self.assumed += 1,
            _ => return Err("invalid discovery category".into()),
        }
        self.scanned += u64::from(h["scanned"].as_bool().ok_or("missing scanned flag")?);
        Ok(())
    }
    fn finish(self, s: &Value, kind: &'static str) -> Check<Report> {
        let total = self.responded + self.silent + self.assumed;
        ensure(s["event"] == "summary", "missing final summary")?;
        for (key, n) in [
            ("targets", total),
            ("responded", self.responded),
            ("no_tcp_response", self.silent),
            ("scanned", self.scanned),
        ] {
            ensure(
                s[key].as_u64() == Some(n),
                "Nmor summary contradicts host records",
            )?;
        }
        let elapsed = s["elapsed_ms"]
            .as_u64()
            .filter(|&x| x <= MAX)
            .ok_or("invalid elapsed time")?;
        Ok(Report {
            kind,
            values: [
                Some(total),
                Some(elapsed),
                None,
                None,
                Some(self.responded),
                Some(self.silent),
                Some(self.assumed),
            ],
        })
    }
}
fn schema(v: &Value) -> Check<()> {
    ensure(v["schema_version"] == "1.0", "expected Nmor schema 1.0")
}
fn decode(s: &str) -> Check<Report> {
    let s = s.trim_start_matches('\u{feff}').trim();
    if s.starts_with('<') {
        return xml(s);
    }
    let mut c = Counts::default();
    if let Ok(v) = parse(s.as_bytes())
        && v.get("result").is_none()
    {
        schema(&v)?;
        for h in v["hosts"].as_array().ok_or("missing host array")? {
            c.host(h)?
        }
        return c.finish(&v["summary"], "Nmor JSON");
    }
    let mut lines = s.lines().filter(|l| !l.trim().is_empty()).peekable();
    while let Some(line) = lines.next() {
        let v = parse(line.as_bytes()).map_err(|_| "invalid JSON or JSONL")?;
        schema(&v)?;
        let item = &v["result"];
        if item["event"] == "summary" {
            ensure(lines.peek().is_none(), "records after summary")?;
            return c.finish(item, "Nmor JSONL");
        }
        c.host(item)?;
    }
    Err("missing JSONL summary".into())
}
fn read(path: &str) -> Check<Report> {
    let path = Path::new(path);
    let meta = path
        .symlink_metadata()
        .map_err(|_| "cannot access report")?;
    ensure(
        meta.is_file() && meta.len() <= LIMIT,
        "expected regular local file up to 16 MiB",
    )?;
    let mut s = String::new();
    File::open(path)
        .and_then(|f| f.take(LIMIT + 1).read_to_string(&mut s))
        .map_err(|_| "cannot read UTF-8 report")?;
    ensure(s.len() as u64 <= LIMIT, "oversized report")?;
    decode(&s)
}

fn render(a: &Report, b: Option<&Report>, format: &str) -> Check<String> {
    let cross = b.is_some_and(|x| x.nmor() != a.nmor());
    let note = if cross {
        format!("{CROSS} {NOTE}")
    } else {
        NOTE.to_owned()
    };
    let mut delta = json!({});
    let mut rows = String::new();
    let mut text = format!("Nmor  /  {}\n", a.kind);
    if let Some(x) = b {
        text.push_str(&format!("Second report  /  {}\n", x.kind))
    }
    let mut csv = String::from("metric,first_source,first,second_source,second,change\r\n");
    let other = b.map_or("", |x| x.kind);
    for (i, &key) in KEYS.iter().enumerate() {
        let first = a.values[i];
        let second = b.and_then(|x| x.values[i]);
        if first.is_none() && second.is_none() {
            continue;
        }
        let diff = first.zip(second).map(|(x, y)| y as i64 - x as i64);
        delta[key] = json!(diff);
        let f = first.map(|x| x.to_string()).unwrap_or_default();
        let s = second.map(|x| x.to_string()).unwrap_or_default();
        let d = diff.map(|x| x.to_string()).unwrap_or_default();
        csv.push_str(&format!("{key},{},{f},{other},{s},{d}\r\n", a.kind));
        let display = |x: Option<u64>| x.map_or_else(|| "·".into(), |n| n.to_string());
        let change = diff.map_or_else(|| "·".into(), |n| format!("{n:+}"));
        let (f, s) = (display(first), display(second));
        let label = LABELS[i];
        text.push_str(&format!("{label:<20} {f:>10}"));
        rows.push_str(&format!("<tr><th scope=row>{label}</th><td>{f}</td>"));
        if b.is_some() {
            text.push_str(&format!("  →  {s:>10}   {change:>10}"));
            rows.push_str(&format!("<td>{s}</td><td>{change}</td>"));
        }
        text.push('\n');
        rows.push_str("</tr>");
    }
    match format {
        "text" => Ok(format!("{text}\n{note}\n")),
        "csv" => Ok(csv),
        "json" => Ok(format!(
            "{}\n",
            json!({"schema":"nmor-summary-1","first":a.export(),"second":b.map(Report::export),"change":b.map(|_|delta),"note":note})
        )),
        "html" => {
            let title = if b.is_some() {
                "Report comparison"
            } else {
                "Report summary"
            };
            let extra = if b.is_some() {
                format!("<th>2 · {other}</th><th>Change</th>")
            } else {
                String::new()
            };
            Ok(include_str!("report.html")
                .replace("TITLE", title)
                .replace("FIRST", a.kind)
                .replace("EXTRA", &extra)
                .replace("ROWS", &rows)
                .replace("NOTE", &note))
        }
        _ => Err("unknown format".into()),
    }
}

fn run(args: &[String]) -> Check<()> {
    let (name, opts) = args
        .split_first()
        .ok_or("expected a file. Try --report --help")?;
    ensure(!name.starts_with('-'), "expected a file before options")?;
    let (mut second, mut fmt, mut out) = (None, None, None);
    for chunk in opts.chunks(2) {
        let [flag, arg] = chunk else {
            return Err("missing option value".into());
        };
        let slot = match flag.as_str() {
            "--compare" => &mut second,
            "--format" => &mut fmt,
            "--output" | "-o" => &mut out,
            _ => return Err("unknown report option".into()),
        };
        ensure(
            !arg.starts_with('-') && slot.replace(arg.as_str()).is_none(),
            "missing or repeated option",
        )?;
    }
    let a = read(name)?;
    let b = second.map(read).transpose()?;
    let data = render(&a, b.as_ref(), fmt.unwrap_or("text"))?;
    if let Some(path) = out {
        let mut f = File::create_new(path).map_err(|_| "output must be a new writable file")?;
        if f.write_all(data.as_bytes())
            .and_then(|_| f.sync_all())
            .is_err()
        {
            let _ = std::fs::remove_file(path);
            return Err("output write failed".into());
        }
    } else {
        io::stdout()
            .lock()
            .write_all(data.as_bytes())
            .map_err(|_| "output write failed")?
    }
    Ok(())
}
pub fn cli() -> ExitCode {
    let Ok(a) = env::args_os()
        .skip(2)
        .map(|v| v.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        return ExitCode::from(2);
    };
    if a == ["--help"] || a == ["-h"] {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Nmor report: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const X: &str = include_str!("../examples/first.xml");
    const J: &str = include_str!("../examples/second.json");
    const L: &str = include_str!("../examples/second.jsonl");
    #[test]
    fn xml_with_stylesheet_and_doctype() {
        let r = decode(X).unwrap();
        assert_eq!(
            r.values,
            [Some(4), Some(2500), Some(3), Some(1), None, None, None]
        );
    }
    #[test]
    fn legacy_no_exit() {
        assert!(decode(&X.replace(" exit=\"success\"", "")).is_ok())
    }
    #[test]
    fn reject_failed_run() {
        assert!(decode(&X.replace("success", "error")).is_err())
    }
    #[test]
    fn reject_inconsistent_xml() {
        assert!(decode(&X.replace("total=\"4\"", "total=\"5\"")).is_err())
    }
    #[test]
    fn reject_bad_elapsed() {
        for s in ["NaN", "-2", "1e999"] {
            assert!(decode(&X.replace("2.50", s)).is_err());
        }
    }
    #[test]
    fn reject_duplicate_xml_summary() {
        assert!(decode(&X.replace("</runstats>", "</runstats><runstats/>")).is_err())
    }
    #[test]
    fn reject_custom_entities() {
        for d in [
            "<!DOCTYPE nmaprun SYSTEM 'file:///missing'>",
            "<!DOCTYPE nmaprun [<!ENTITY x 'y'>]>",
        ] {
            assert!(decode(&X.replace("<!DOCTYPE nmaprun>", d)).is_err());
        }
    }
    #[test]
    fn reject_missing_or_malformed() {
        for v in [
            "",
            "{}",
            "[]",
            "<nmaprun>",
            "<x/>",
            "{",
            "null",
            r#"{"schema_version":"1.0","schema_version":"1.0"}"#,
        ] {
            assert!(decode(v).is_err())
        }
    }
    #[test]
    fn both_nmor_encodings_match() {
        let a = decode(J).unwrap();
        assert_eq!(a.values, decode(L).unwrap().values);
        assert_eq!(
            a.values,
            [Some(5), Some(1050), None, None, Some(3), Some(2), Some(0)]
        );
    }
    #[test]
    fn reject_unsupported_schema() {
        assert!(decode(&J.replace("\"1.0\"", "\"2.0\"")).is_err())
    }
    #[test]
    fn incomplete_jsonl() {
        assert!(decode(L.lines().next().unwrap()).is_err())
    }
    #[test]
    fn repeated_jsonl_summary() {
        assert!(decode(&format!("{L}{L}")).is_err())
    }
    #[test]
    fn reject_duplicate_json_fields() {
        assert!(decode(&J.replace("\"targets\":5", "\"targets\":4,\"targets\":5")).is_err())
    }
    #[test]
    fn reject_false_totals() {
        for m in ["targets", "responded", "no_tcp_response", "scanned"] {
            let mut j = parse(J.as_bytes()).unwrap();
            j["summary"][m] = json!(9);
            assert!(decode(&j.to_string()).is_err());
        }
    }
    #[test]
    fn assumed_is_separate() {
        let mut j = parse(J.as_bytes()).unwrap();
        j["hosts"][0]["discovery"] = json!("assumed_up");
        j["summary"]["responded"] = json!(2);
        let v = decode(&j.to_string()).unwrap();
        assert_eq!(v.values[6], Some(1));
    }
    #[test]
    fn cross_source_diff() {
        let a = decode(X).unwrap();
        let b = decode(J).unwrap();
        let result = render(&a, Some(&b), "json").unwrap();
        let v = parse(result.as_bytes()).unwrap();
        assert_eq!(v["change"]["total"], 1);
        assert_eq!(v["change"]["elapsed_ms"], -1450);
        assert!(v["change"]["down"].is_null() && v["change"]["no_tcp_response"].is_null());
        assert!(result.contains(CROSS));
    }
    #[test]
    fn same_source_delta() {
        let a = decode(J).unwrap();
        let b = decode(L).unwrap();
        let result = render(&a, Some(&b), "csv").unwrap();
        assert!(result.contains("responded,Nmor JSON,3,Nmor JSONL,3,0"));
    }
    #[test]
    fn no_private_fields() {
        for fmt in ["text", "csv", "html", "json"] {
            let s = render(&decode(X).unwrap(), Some(&decode(J).unwrap()), fmt).unwrap();
            for private in [
                "192.0.2.",
                "private-fixture",
                "test-b",
                "file:///",
                "unused.xsl",
            ] {
                assert!(!s.contains(private));
            }
        }
    }
    #[test]
    fn unknown_format() {
        assert!(render(&decode(X).unwrap(), None, "pdf").is_err())
    }
}
