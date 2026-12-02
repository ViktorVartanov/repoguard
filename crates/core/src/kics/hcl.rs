//! Terraform (HCL) → JSON в том виде, в каком его видят правила KICS
//! (`pkg/parser/terraform/converter/default.go`, Apache-2.0, Checkmarx).
//!
//! - блоки с метками вкладываются: `resource "aws_s3_bucket" "b" {}` → `resource.aws_s3_bucket.b`;
//! - повторный блок с тем же именем превращает значение в массив;
//! - `count = 0` убирает блок;
//! - выражения, которые нельзя вычислить, становятся строкой `${исходный текст}`;
//! - `var.x` подставляется из `default` переменной или из `.tfvars`;
//! - `_kics_lines` хранит номера строк для каждого ключа (по ним KICS находит строку находки).

use std::collections::HashMap;

use hcl_edit::expr::{Expression, ObjectKey, TraversalOperator};
use hcl_edit::structure::{Body, Structure};
use hcl_edit::template::{Element, Template};
use hcl_edit::Span;
use serde_json::{json, Map, Value};

pub type Vars = HashMap<String, Value>;

struct Conv<'a> {
    src: &'a str,
    starts: Vec<usize>,
    vars: &'a Vars,
}

impl Conv<'_> {
    fn line(&self, offset: usize) -> usize {
        self.starts.partition_point(|&s| s <= offset)
    }

    fn source(&self, span: Option<std::ops::Range<usize>>) -> String {
        span.and_then(|r| self.src.get(r)).unwrap_or("").trim().to_string()
    }

    fn wrap(&self, e: &Expression) -> Value {
        Value::String(format!("${{{}}}", self.source(e.span())))
    }

    fn body(&self, body: &Body, def_line: usize) -> Option<Value> {
        // count = 0 — ресурса нет
        for s in body.iter() {
            if let Structure::Attribute(a) = s {
                if a.key.as_str() == "count" && matches!(self.expr(&a.value), Value::Number(ref n) if n.as_f64() == Some(0.0)) {
                    return None;
                }
            }
        }
        let mut out = Map::new();
        let mut lines = Map::new();
        lines.insert("_kics__default".into(), json!({ "_kics_line": def_line }));
        for s in body.iter() {
            match s {
                Structure::Attribute(a) => {
                    let key = a.key.as_str().to_string();
                    out.insert(key.clone(), self.expr(&a.value));
                    let line = a.span().map_or(0, |r| self.line(r.start));
                    let mut lo = json!({ "_kics_line": line });
                    let arr = self.arr_lines(&a.value);
                    if !arr.is_empty() {
                        lo["_kics_arr"] = Value::Array(arr);
                    }
                    lines.insert(format!("_kics_{key}"), lo);
                }
                Structure::Block(b) => {
                    let line = b.ident.span().or(b.span()).map_or(0, |r| self.line(r.start));
                    lines.insert(format!("_kics_{}", b.ident.as_str()), json!({ "_kics_line": line }));
                    let Some(value) = self.body(&b.body, line) else { continue };
                    let mut keys: Vec<String> = vec![b.ident.as_str().to_string()];
                    for l in &b.labels {
                        keys.push(match l {
                            hcl_edit::structure::BlockLabel::Ident(i) => i.as_str().to_string(),
                            hcl_edit::structure::BlockLabel::String(s) => s.value().to_string(),
                        });
                    }
                    insert_block(&mut out, &keys, value);
                }
            }
        }
        out.insert("_kics_lines".into(), Value::Object(lines));
        Some(Value::Object(out))
    }

    fn arr_lines(&self, e: &Expression) -> Vec<Value> {
        let Expression::Array(a) = e else { return Vec::new() };
        a.iter()
            .map(|el| {
                let start = el.span().map_or(0, |r| self.line(r.start));
                let mut m = Map::new();
                match el {
                    Expression::Object(o) => {
                        m.insert("_kics__default".into(), json!({ "_kics_line": start + 1 }));
                        for (k, _) in o.iter() {
                            let line = k.span().map_or(start, |r| self.line(r.start));
                            m.insert(format!("_kics_{}", self.key(k)), json!({ "_kics_line": line }));
                        }
                    }
                    Expression::Array(_) => {
                        m.insert("_kics__default".into(), json!({ "_kics_line": 0, "_kics_arr": self.arr_lines(el) }));
                    }
                    _ => {
                        m.insert("_kics__default".into(), json!({ "_kics_line": start }));
                    }
                }
                Value::Object(m)
            })
            .collect()
    }

    fn key(&self, k: &ObjectKey) -> String {
        match k {
            ObjectKey::Ident(i) => i.as_str().to_string(),
            ObjectKey::Expression(e) => match self.expr(e) {
                Value::String(s) => s,
                other => other.to_string(),
            },
        }
    }

    fn expr(&self, e: &Expression) -> Value {
        match e {
            Expression::Null(_) => Value::Null,
            Expression::Bool(b) => Value::Bool(*b.value()),
            Expression::Number(n) => {
                let n = n.value();
                if let Some(i) = n.as_i64() {
                    json!(i)
                } else if let Some(u) = n.as_u64() {
                    json!(u)
                } else {
                    json!(n.as_f64().unwrap_or(0.0))
                }
            }
            Expression::String(s) => Value::String(s.value().to_string()),
            Expression::Array(a) => Value::Array(a.iter().map(|x| self.expr(x)).collect()),
            Expression::Object(o) => {
                let mut m = Map::new();
                for (k, v) in o.iter() {
                    m.insert(self.key(k), self.expr(v.expr()));
                }
                Value::Object(m)
            }
            Expression::StringTemplate(t) => Value::String(self.template(t)),
            Expression::HeredocTemplate(h) => Value::String(self.template(&h.template)),
            Expression::Parenthesis(p) => self.expr(p.inner()),
            Expression::Traversal(t) => self.traversal(e, t).unwrap_or_else(|| self.wrap(e)),
            Expression::FuncCall(f) => self.func(e, f).unwrap_or_else(|| self.wrap(e)),
            Expression::Conditional(c) => match self.expr(&c.cond_expr) {
                Value::Bool(true) => self.expr(&c.true_expr),
                Value::Bool(false) => self.expr(&c.false_expr),
                _ => self.wrap(e),
            },
            Expression::UnaryOp(u) => match (u.operator.value(), self.expr(&u.expr)) {
                (hcl_edit::expr::UnaryOperator::Not, Value::Bool(b)) => Value::Bool(!b),
                (hcl_edit::expr::UnaryOperator::Neg, Value::Number(n)) => {
                    n.as_i64().map(|i| json!(-i)).unwrap_or_else(|| json!(-n.as_f64().unwrap_or(0.0)))
                }
                _ => self.wrap(e),
            },
            _ => self.wrap(e),
        }
    }

    fn template(&self, t: &Template) -> String {
        let mut s = String::new();
        for el in t.iter() {
            match el {
                Element::Literal(l) => s.push_str(l.value()),
                Element::Interpolation(i) => match self.expr(&i.expr) {
                    Value::String(v) if !v.starts_with("${") => s.push_str(&v),
                    Value::Number(n) => s.push_str(&n.to_string()),
                    Value::Bool(b) => s.push_str(&b.to_string()),
                    _ => s.push_str(&format!("${{{}}}", self.source(i.expr.span()))),
                },
                Element::Directive(d) => s.push_str(&self.source(d.span())),
            }
        }
        s
    }

    /// `var.name` → значение переменной; остальные обращения KICS не вычисляет.
    fn traversal(&self, _e: &Expression, t: &hcl_edit::expr::Traversal) -> Option<Value> {
        let Expression::Variable(root) = &t.expr else { return None };
        if root.as_str() != "var" {
            return None;
        }
        let mut ops = t.operators.iter();
        let TraversalOperator::GetAttr(name) = ops.next()?.value() else { return None };
        let mut v = self.vars.get(name.as_str())?.clone();
        for op in ops {
            v = match op.value() {
                TraversalOperator::GetAttr(k) => v.get(k.as_str())?.clone(),
                TraversalOperator::Index(i) => match self.expr(i) {
                    Value::Number(n) => v.get(n.as_u64()? as usize)?.clone(),
                    Value::String(k) => v.get(&k)?.clone(),
                    _ => return None,
                },
                TraversalOperator::LegacyIndex(i) => v.get(*i.value() as usize)?.clone(),
                _ => return None,
            };
        }
        Some(v)
    }

    /// Функции без побочных эффектов, которые встречаются в политиках: jsonencode, tolist…
    fn func(&self, _e: &Expression, f: &hcl_edit::expr::FuncCall) -> Option<Value> {
        if !f.name.namespace.is_empty() {
            return None;
        }
        let args: Vec<Value> = f.args.iter().map(|a| self.expr(a)).collect();
        if args.iter().any(has_unknown) {
            return None;
        }
        let one = || args.first().cloned();
        Some(match f.name.name.as_str() {
            "jsonencode" => Value::String(go_json(&one()?)),
            "jsondecode" => serde_json::from_str(one()?.as_str()?).ok()?,
            "tolist" | "toset" | "tomap" | "tostring" | "tonumber" | "tobool" | "sensitive" | "nonsensitive" => one()?,
            "lower" => Value::String(one()?.as_str()?.to_lowercase()),
            "upper" => Value::String(one()?.as_str()?.to_uppercase()),
            "concat" => Value::Array(args.iter().filter_map(|a| a.as_array()).flatten().cloned().collect()),
            "merge" => {
                let mut m = Map::new();
                for a in &args {
                    m.extend(a.as_object()?.clone());
                }
                Value::Object(m)
            }
            _ => return None,
        })
    }
}

fn has_unknown(v: &Value) -> bool {
    match v {
        Value::String(s) => s.starts_with("${"),
        Value::Array(a) => a.iter().any(has_unknown),
        Value::Object(o) => o.values().any(has_unknown),
        _ => false,
    }
}

/// JSON как у Go `json.Marshal` для cty: ключи по алфавиту, без пробелов.
fn go_json(v: &Value) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut keys: Vec<_> = o.keys().collect();
                keys.sort();
                Value::Object(keys.into_iter().map(|k| (k.clone(), sorted(&o[k]))).collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sorted(v)).unwrap_or_default()
}

fn insert_block(out: &mut Map<String, Value>, keys: &[String], value: Value) {
    let (last, path) = keys.split_last().expect("block key");
    let mut cur = out;
    for k in path {
        let entry = cur.entry(k.clone()).or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            return;
        }
        cur = entry.as_object_mut().expect("object");
    }
    match cur.get_mut(last) {
        Some(Value::Array(list)) => list.push(value),
        Some(existing) => {
            let prev = existing.take();
            *existing = Value::Array(vec![prev, value]);
        }
        None => {
            cur.insert(last.clone(), value);
        }
    }
}

fn line_starts(src: &str) -> Vec<usize> {
    std::iter::once(0).chain(src.match_indices('\n').map(|(i, _)| i + 1)).collect()
}

/// Значения `variable "x" { default = … }` и присваивания из `.tfvars` одной папки.
pub fn collect_vars(files: &[(&str, &str)]) -> Vars {
    let empty = Vars::new();
    let mut vars = Vars::new();
    let mut tfvars = Vars::new();
    for (path, src) in files {
        let Ok(body) = hcl_edit::parser::parse_body(src) else { continue };
        let c = Conv { src, starts: line_starts(src), vars: &empty };
        if path.ends_with(".tfvars") || path.ends_with(".tfvars.json") {
            for s in body.iter() {
                if let Structure::Attribute(a) = s {
                    tfvars.insert(a.key.as_str().to_string(), c.expr(&a.value));
                }
            }
            continue;
        }
        for s in body.iter() {
            let Structure::Block(b) = s else { continue };
            if b.ident.as_str() != "variable" {
                continue;
            }
            let Some(name) = b.labels.first().map(|l| match l {
                hcl_edit::structure::BlockLabel::Ident(i) => i.as_str().to_string(),
                hcl_edit::structure::BlockLabel::String(s) => s.value().to_string(),
            }) else { continue };
            for s in b.body.iter() {
                if let Structure::Attribute(a) = s {
                    if a.key.as_str() == "default" {
                        let v = c.expr(&a.value);
                        if !has_unknown(&v) {
                            vars.insert(name.clone(), v);
                        }
                    }
                }
            }
        }
    }
    vars.extend(tfvars);
    vars
}

/// Документ KICS для одного .tf-файла. `None`, если файл не разбирается.
pub fn to_document(src: &str, vars: &Vars) -> Option<Value> {
    let body = hcl_edit::parser::parse_body(src).ok()?;
    let c = Conv { src, starts: line_starts(src), vars };
    c.body(&body, 0)
}
