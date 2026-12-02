//! YAML (и JSON) → документы KICS с `_kics_lines`, как `pkg/model/model_yaml.go` KICS
//! (Apache-2.0, Checkmarx): только bool, int и null превращаются в значения, остальное — строки;
//! список на верхнем уровне становится `{"playbooks": [...]}`; `<<: *alias` сливается в объект.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

#[derive(Debug, Clone)]
enum Node {
    Scalar { value: String, plain: bool, tag: Option<String>, line: usize },
    Seq { items: Vec<Node>, line: usize },
    Map { pairs: Vec<(Node, Node)>, line: usize },
    /// Ссылка `*name` на узел с якорем `&name`.
    Alias { target: Box<Node>, line: usize },
}

impl Node {
    fn line(&self) -> usize {
        match self {
            Node::Scalar { line, .. } | Node::Seq { line, .. } | Node::Map { line, .. } | Node::Alias { line, .. } => *line,
        }
    }
}

enum Frame {
    Seq(Vec<Node>, usize, usize),
    Map(Vec<(Node, Node)>, Option<Node>, usize, usize),
}

#[derive(Default)]
struct Builder {
    docs: Vec<Node>,
    stack: Vec<Frame>,
    anchors: HashMap<usize, Node>,
}

fn tag_name(t: &Option<Tag>) -> Option<String> {
    t.as_ref().map(|t| format!("{}{}", t.handle, t.suffix))
}

impl Builder {
    fn push(&mut self, node: Node, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, node.clone());
        }
        match self.stack.last_mut() {
            None => self.docs.push(node),
            Some(Frame::Seq(items, _, _)) => items.push(node),
            Some(Frame::Map(pairs, key, _, _)) => match key.take() {
                None => *key = Some(node),
                Some(k) => pairs.push((k, node)),
            },
        }
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        let line = mark.line();
        match ev {
            Event::Scalar(value, style, anchor, tag) => {
                let plain = style == TScalarStyle::Plain;
                self.push(Node::Scalar { value, plain, tag: tag_name(&tag), line }, anchor);
            }
            Event::SequenceStart(anchor, _) => self.stack.push(Frame::Seq(Vec::new(), anchor, line)),
            Event::MappingStart(anchor, _) => self.stack.push(Frame::Map(Vec::new(), None, anchor, line)),
            Event::SequenceEnd | Event::MappingEnd => {
                let (node, anchor) = match self.stack.pop() {
                    Some(Frame::Seq(items, a, l)) => (Node::Seq { items, line: l }, a),
                    Some(Frame::Map(pairs, _, a, l)) => (Node::Map { pairs, line: l }, a),
                    None => return,
                };
                self.push(node, anchor);
            }
            Event::Alias(id) => {
                if let Some(target) = self.anchors.get(&id).cloned() {
                    self.push(Node::Alias { target: Box::new(target), line }, 0);
                }
            }
            _ => {}
        }
    }
}

/// Значение скаляра как у yaml.v3 + `scalarNodeResolver` KICS.
fn scalar(value: &str, plain: bool, tag: &Option<String>) -> Value {
    let t = match tag.as_deref() {
        Some(t) => t.trim_start_matches("tag:yaml.org,2002:").trim_start_matches("!!").to_string(),
        None if !plain => "str".into(),
        None => match value {
            "" | "~" | "null" | "Null" | "NULL" => "null".into(),
            "true" | "True" | "TRUE" | "false" | "False" | "FALSE" => "bool".into(),
            v if is_int(v) => "int".into(),
            _ => "str".into(),
        },
    };
    match t.as_str() {
        "null" => Value::Null,
        "bool" => match value.to_ascii_lowercase().as_str() {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(value.into()),
        },
        "int" => parse_int(value).map(|i| json!(i)).unwrap_or_else(|| Value::String(value.into())),
        _ => Value::String(value.into()),
    }
}

fn is_int(v: &str) -> bool {
    let s = v.strip_prefix(['-', '+']).unwrap_or(v);
    !s.is_empty()
        && (s.bytes().all(|b| b.is_ascii_digit())
            || s.strip_prefix("0x").is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
            || s.strip_prefix("0o").is_some_and(|o| !o.is_empty() && o.bytes().all(|b| (b'0'..=b'7').contains(&b))))
}

/// `strconv.ParseInt(v, 0, 64)`: 0x…, 0o…, 0… (восьмеричное), иначе десятичное.
fn parse_int(v: &str) -> Option<i64> {
    let (neg, s) = match v.as_bytes().first() {
        Some(b'-') => (true, &v[1..]),
        Some(b'+') => (false, &v[1..]),
        _ => (false, v),
    };
    let n = if let Some(h) = s.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else if let Some(o) = s.strip_prefix("0o") {
        i64::from_str_radix(o, 8).ok()?
    } else if s.len() > 1 && s.starts_with('0') {
        i64::from_str_radix(&s[1..], 8).ok()?
    } else {
        s.parse().ok()?
    };
    Some(if neg { -n } else { n })
}

fn unmarshal(n: &Node) -> Value {
    match n {
        Node::Scalar { value, plain, tag, .. } => scalar(value, *plain, tag),
        Node::Seq { items, .. } => json!({ "playbooks": items.iter().map(unmarshal).collect::<Vec<_>>() }),
        Node::Alias { target, .. } => unmarshal(target),
        Node::Map { pairs, .. } => {
            let mut m = Map::new();
            for (k, v) in pairs {
                let Node::Scalar { value: key, .. } = k else { continue };
                match v {
                    Node::Scalar { .. } => {
                        m.insert(key.clone(), unmarshal(v));
                    }
                    Node::Map { .. } => {
                        let mut t = unmarshal(v);
                        t["_kics_lines"] = lines(v, k.line());
                        m.insert(key.clone(), t);
                    }
                    Node::Seq { items, .. } => {
                        m.insert(key.clone(), Value::Array(items.iter().map(unmarshal).collect()));
                    }
                    Node::Alias { target, .. } => {
                        if key == "<<" {
                            if let Value::Object(t) = unmarshal(target) {
                                for (tk, tv) in t {
                                    if tk != "_kics_lines" {
                                        m.insert(tk, tv);
                                    }
                                }
                            }
                        } else {
                            let mut val = unmarshal(target);
                            if val.is_object() {
                                val["_kics_lines"] = lines(target, k.line());
                            }
                            m.insert(key.clone(), val);
                        }
                    }
                }
            }
            Value::Object(m)
        }
    }
}

fn line_obj(line: usize, arr: Vec<Value>) -> Value {
    if arr.is_empty() {
        json!({ "_kics_line": line })
    } else {
        json!({ "_kics_line": line, "_kics_arr": arr })
    }
}

fn lines(n: &Node, def: usize) -> Value {
    let n = match n {
        Node::Alias { target, .. } => target.as_ref(),
        other => other,
    };
    let mut m = Map::new();
    match n {
        Node::Seq { items, .. } => {
            m.insert("_kics__default".into(), line_obj(def, items.iter().map(|c| lines(c, c.line())).collect()));
        }
        Node::Map { pairs, .. } => {
            m.insert("_kics__default".into(), line_obj(def, Vec::new()));
            for (k, v) in pairs {
                let key = match k {
                    Node::Scalar { value, .. } => value.clone(),
                    _ => continue,
                };
                let mut arr = Vec::new();
                if let Node::Seq { items, .. } = v {
                    for e in items {
                        let d = match e {
                            Node::Scalar { line, .. } => *line,
                            Node::Map { pairs, .. } if !pairs.is_empty() => pairs[0].0.line(),
                            _ => k.line(),
                        };
                        arr.push(lines(e, d));
                    }
                }
                if key == "<<" {
                    if let Node::Alias { target, .. } = v {
                        if let Value::Object(al) = lines(target, target.line()) {
                            for (ak, av) in al {
                                if ak != "_kics__default" {
                                    m.insert(ak, av);
                                }
                            }
                        }
                        continue;
                    }
                }
                m.insert(format!("_kics_{key}"), line_obj(k.line(), arr));
            }
        }
        _ => {
            m.insert("_kics__default".into(), line_obj(def, Vec::new()));
        }
    }
    Value::Object(m)
}

/// Документы одного YAML-файла (несколько, если в файле есть `---`).
pub fn documents(src: &str) -> Vec<Value> {
    let mut b = Builder::default();
    let mut parser = Parser::new_from_str(src);
    if parser.load(&mut b, true).is_err() {
        return Vec::new();
    }
    b.docs
        .iter()
        .filter_map(|root| {
            let mut v = unmarshal(root);
            let o = v.as_object_mut()?;
            if o.is_empty() {
                return None;
            }
            o.insert("_kics_lines".into(), lines(root, 0));
            Some(v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_values_and_lines_follow_kics() {
        let d = documents("apiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n  replicas: 3\n  ratio: 0.5\n  containers:\n    - name: a\n      image: nginx\n");
        assert_eq!(d.len(), 1);
        let d = &d[0];
        assert_eq!(d["spec"]["hostPID"], json!(true));
        assert_eq!(d["spec"]["replicas"], json!(3));
        // float в KICS остаётся строкой
        assert_eq!(d["spec"]["ratio"], json!("0.5"));
        assert_eq!(d["spec"]["containers"][0]["image"], json!("nginx"));
        assert_eq!(d["_kics_lines"]["_kics_kind"]["_kics_line"], json!(2));
        assert_eq!(d["spec"]["_kics_lines"]["_kics_hostPID"]["_kics_line"], json!(4));
        assert_eq!(d["spec"]["_kics_lines"]["_kics_containers"]["_kics_arr"][0]["_kics_image"]["_kics_line"], json!(9));
        assert_eq!(documents("a: 1\n---\nb: 2\n").len(), 2);
        assert_eq!(documents("- hosts: all\n")[0]["playbooks"][0]["hosts"], json!("all"));
    }
}
