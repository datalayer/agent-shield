// Copyright (c) 2025-2026 Datalayer, Inc.
//
// BSD 3-Clause License

//! The Python binding to Dogwood's reference interpreter.
//!
//! Each function hands its texts to one function of `dogwood-ops` (the crate Dogwood's own CLI is a
//! shell over) and turns the owned report it gets back into frozen Python objects. The work runs
//! with the GIL released, on a thread of its own with a stack of a known size (Python's other threads
//! have as little as 512 KB on macOS): a panic ends that thread and reaches Python as `EnginePanic`.

use dogwood_formatter::format_policies;
use dogwood_ops::{OpError, SchemaInputs, Verdict as OpVerdict, ops};
use miette::{Diagnostic as _, SourceCode, SourceSpan};
use pyo3::PyClass;
use pyo3::create_exception;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyTuple;
use serde_json::Value;

/// The Dogwood release the module holds.
const DOGWOOD_VERSION: &str = "1.2.1";
/// The commit of that release.
const DOGWOOD_REVISION: &str = "eea59a031e0d3429ac5c3b6deabda386e79a0a61";

/// The largest policy set or macro library read, in bytes.
const MAX_POLICY_BYTES: usize = 1024 * 1024;
/// The largest schema read, in bytes.
const MAX_SCHEMA_BYTES: usize = 1024 * 1024;
/// The largest trace read, in bytes.
const MAX_TRACE_BYTES: usize = 16 * 1024 * 1024;
/// The most events a trace holds: the interpreter reads the history again at each decision.
const MAX_TRACE_EVENTS: usize = 20_000;

/// The stack of the thread the interpreter runs on.
const STACK_BYTES: usize = 32 * 1024 * 1024;

create_exception!(
    agent_shield_dogwood,
    DogwoodError,
    PyValueError,
    "Dogwood refuses a text it was given. `diagnostics` says each reason and where."
);
create_exception!(
    agent_shield_dogwood,
    InputTooLarge,
    PyValueError,
    "A text is larger than the binding reads; Dogwood was not run."
);
create_exception!(
    agent_shield_dogwood,
    EnginePanic,
    PyRuntimeError,
    "The interpreter panicked: a bug in Dogwood or in the binding, never an answer."
);

// -- what Python reads --------------------------------------------------------------------------

/// One finding of Dogwood's, and where it stands in the text it is about.
#[pyclass(frozen, get_all, module = "agent_shield_dogwood")]
struct Diagnostic {
    severity: String,
    message: String,
    code: Option<String>,
    help: Option<String>,
    /// What each label adds to the message, when it says something.
    label: Option<String>,
    /// The text the positions are in: policies, policy_schema, event_schema, macros or trace.
    source: Option<&'static str>,
    line: Option<usize>,
    column: Option<usize>,
    start: Option<usize>,
    end: Option<usize>,
}

#[pymethods]
impl Diagnostic {
    fn __str__(&self) -> String {
        match (self.source, self.line, self.column) {
            (Some(source), Some(line), Some(column)) => {
                format!("{source} line {line}, column {column}: {}", self.message)
            }
            _ => self.message.clone(),
        }
    }

    fn __repr__(&self) -> String {
        format!("Diagnostic({}: {:?})", self.severity, self.__str__())
    }
}

/// What `check` found.
#[pyclass(frozen, get_all, module = "agent_shield_dogwood")]
struct Check {
    ok: bool,
    validated: bool,
    policies: usize,
    temporal_policies: usize,
    temporal_blocks: usize,
    diagnostics: Py<PyTuple>,
}

#[pymethods]
impl Check {
    fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "Check(ok={}, validated={}, policies={}, diagnostics={})",
            python_bool(self.ok),
            python_bool(self.validated),
            self.policies,
            self.diagnostics.bind(py).len()
        )
    }
}

/// A policy set lowered to Cedar.
#[pyclass(frozen, get_all, module = "agent_shield_dogwood")]
struct Lowered {
    cedar_policies: String,
    cedar_schema: String,
    cedar_schema_json: String,
    self_contained: bool,
    temporal_fields: Py<PyTuple>,
    decision_kinds: Py<PyTuple>,
}

/// What was decided at one decision event of a trace.
#[pyclass(frozen, get_all, module = "agent_shield_dogwood")]
struct Verdict {
    index: usize,
    position: usize,
    timestamp: i64,
    allowed: bool,
    rules: Py<PyTuple>,
    errors: Py<PyTuple>,
}

#[pymethods]
impl Verdict {
    fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "Verdict(index={}, timestamp={}, allowed={}, rules={}, errors={})",
            self.index,
            self.timestamp,
            python_bool(self.allowed),
            self.rules.bind(py).as_any(),
            self.errors.bind(py).len()
        )
    }
}

/// A history event that does not conform to the event schema, so no decision saw it.
#[pyclass(frozen, get_all, module = "agent_shield_dogwood")]
struct Rejected {
    position: usize,
    timestamp: i64,
    reason: String,
}

#[pymethods]
impl Rejected {
    fn __repr__(&self) -> String {
        format!(
            "Rejected(position={}, timestamp={}, reason={:?})",
            self.position, self.timestamp, self.reason
        )
    }
}

/// The verdicts of a trace, and the history events that were left out.
#[pyclass(frozen, get_all, module = "agent_shield_dogwood")]
struct Replay {
    verdicts: Py<PyTuple>,
    rejected: Py<PyTuple>,
}

fn python_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

// -- the texts, their sizes and their positions -------------------------------------------------

/// The texts of a call, owned so that the thread outlives nothing it reads.
struct Texts {
    policies: String,
    policy_schema: Option<String>,
    event_schema: Option<String>,
    macros: Option<String>,
    trace: Option<String>,
}

impl Texts {
    fn within_limits(&self) -> PyResult<()> {
        let sizes = [
            ("the policy set", Some(&self.policies), MAX_POLICY_BYTES),
            ("the macro library", self.macros.as_ref(), MAX_POLICY_BYTES),
            ("the policy schema", self.policy_schema.as_ref(), MAX_SCHEMA_BYTES),
            ("the event schema", self.event_schema.as_ref(), MAX_SCHEMA_BYTES),
            ("the trace", self.trace.as_ref(), MAX_TRACE_BYTES),
        ];
        for (what, text, limit) in sizes {
            if let Some(text) = text.filter(|text| text.len() > limit) {
                return Err(InputTooLarge::new_err(format!(
                    "{what} is {} bytes, over the limit of {limit}",
                    text.len()
                )));
            }
        }
        let events = self.trace.as_ref().map_or(0, |t| t.lines().filter(|l| !l.trim().is_empty()).count());
        if events > MAX_TRACE_EVENTS {
            return Err(InputTooLarge::new_err(format!(
                "the trace holds {events} events, over the limit of {MAX_TRACE_EVENTS}"
            )));
        }
        Ok(())
    }

    fn schemas(&self) -> SchemaInputs<'_> {
        // Information providers are scripts Dogwood would run: the binding takes none.
        SchemaInputs {
            event_schema: self.event_schema.as_deref(),
            providers: None,
            macros: self.macros.as_deref(),
        }
    }

    fn action_schema(&self) -> &str {
        self.policy_schema.as_deref().unwrap_or_default()
    }

    /// Which of the texts an error carries: its spans are offsets in that one.
    fn carried(&self, code: &dyn SourceCode) -> Option<(&'static str, &str)> {
        [
            ("policies", Some(self.policies.as_str())),
            ("policy_schema", self.policy_schema.as_deref()),
            ("trace", self.trace.as_deref()),
            ("event_schema", self.event_schema.as_deref()),
            ("macros", self.macros.as_deref()),
        ]
        .into_iter()
        .filter_map(|(name, text)| text.map(|text| (name, text)))
        .find(|(_, text)| is_source(code, text))
    }
}

/// The number of characters before a byte offset: Python's own index in the text.
fn characters(text: &str, offset: usize) -> usize {
    text.char_indices().take_while(|(at, _)| *at < offset).count()
}

/// Whether an error's source is this text: miette reads a source back a span at a time, and refuses one
/// that ends more than a byte past it.
fn is_source(code: &dyn SourceCode, text: &str) -> bool {
    let read = |length: usize| code.read_span(&SourceSpan::from((0, length)), 0, 0);
    read(text.len()).is_ok_and(|said| said.data() == text.as_bytes()) && read(text.len() + 2).is_err()
}

impl Diagnostic {
    /// A finding in the JSON Dogwood's crates write: the shape its CLI and its bindings share.
    fn of(found: &Value, text: Option<(&'static str, &str)>) -> Self {
        let words = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
        let number = |value: &Value, key: &str| {
            value.get(key).and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok())
        };
        let label = found.get("labels").and_then(|labels| labels.get(0));
        let mut said = Diagnostic {
            severity: words(found, "severity").unwrap_or_else(|| "error".to_string()),
            message: words(found, "message").unwrap_or_default(),
            code: words(found, "code"),
            help: words(found, "help"),
            label: label.and_then(|label| words(label, "message")),
            source: None,
            line: None,
            column: None,
            start: None,
            end: None,
        };
        let at = label.and_then(|label| Some((number(label, "start")?, number(label, "len")?)));
        if let (Some((start, length)), Some((name, text))) = (at, text)
            && start <= text.len()
        {
            let first = characters(text, start);
            let before: Vec<char> = text.chars().take(first).collect();
            said.source = Some(name);
            said.line = Some(before.iter().filter(|c| **c == '\n').count() + 1);
            said.column = Some(before.iter().rev().take_while(|c| **c != '\n').count() + 1);
            said.start = Some(first);
            said.end = Some(characters(text, start.saturating_add(length)));
        }
        said
    }

    /// An error of Dogwood's as its findings, the first one first.
    fn all_of(error: &OpError, texts: &Texts) -> Vec<Self> {
        let text = error.source_code().and_then(|code| texts.carried(code));
        let Ok(found) = serde_json::to_value(error) else {
            return vec![Self::of(&serde_json::json!({ "message": error.to_string() }), None)];
        };
        let related = found.get("related").and_then(Value::as_array).cloned().unwrap_or_default();
        std::iter::once(&found).chain(&related).map(|one| Self::of(one, text)).collect()
    }
}

// -- running Dogwood ----------------------------------------------------------------------------

/// Runs `work` without the GIL, on a thread with a stack of `STACK_BYTES`; a panic is `EnginePanic`.
fn run<T: Send>(py: Python<'_>, work: impl FnOnce() -> T + Send) -> PyResult<T> {
    let done = py.detach(|| {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("dogwood".to_string())
                .stack_size(STACK_BYTES)
                .spawn_scoped(scope, work)
                .map(|thread| thread.join())
        })
    });
    match done {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(panic)) => {
            let said = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("no message");
            Err(EnginePanic::new_err(format!("Dogwood's interpreter panicked: {said}")))
        }
        Err(refused) => Err(PyRuntimeError::new_err(format!("no thread to run Dogwood on: {refused}"))),
    }
}

/// Dogwood's refusal as a `DogwoodError`, its findings under `diagnostics`.
fn refused(py: Python<'_>, found: Vec<Diagnostic>) -> PyErr {
    let sentence = found.first().map(Diagnostic::__str__).unwrap_or_default();
    let error = DogwoodError::new_err(sentence);
    match tuple_of(py, found).and_then(|found| error.value(py).setattr("diagnostics", found)) {
        Ok(()) => error,
        Err(other) => other,
    }
}

fn tuple_of<T: PyClass + Into<PyClassInitializer<T>>>(
    py: Python<'_>,
    items: Vec<T>,
) -> PyResult<Py<PyTuple>> {
    let items = items.into_iter().map(|item| Py::new(py, item)).collect::<PyResult<Vec<_>>>()?;
    Ok(PyTuple::new(py, items)?.unbind())
}

// -- the functions ------------------------------------------------------------------------------

/// Read a set: its syntax and its macros, and its types when `policy_schema` is given.
///
/// A refusal is a diagnostic of the answer, not an exception.
#[pyfunction]
#[pyo3(signature = (policies, *, policy_schema=None, event_schema=None, macros=None))]
fn check(
    py: Python<'_>,
    policies: String,
    policy_schema: Option<String>,
    event_schema: Option<String>,
    macros: Option<String>,
) -> PyResult<Check> {
    let texts = Texts { policies, policy_schema, event_schema, macros, trace: None };
    texts.within_limits()?;
    let (parsed, validated, found) = run(py, || {
        let parsed = match ops::check_parse(&texts.policies, &texts.schemas()) {
            Ok(parsed) => parsed,
            Err(error) => return (None, false, Diagnostic::all_of(&error, &texts)),
        };
        if texts.policy_schema.is_none() {
            return (Some(parsed), false, Vec::new());
        }
        match ops::validate_policies(&texts.policies, &texts.schemas(), texts.action_schema()) {
            Err(error) => (Some(parsed), false, Diagnostic::all_of(&error, &texts)),
            Ok(report) => {
                let text = Some(("policies", texts.policies.as_str()));
                let found = report
                    .errors
                    .iter()
                    .chain(&report.warnings)
                    .map(|one| Diagnostic::of(&serde_json::to_value(one).unwrap_or_default(), text))
                    .collect();
                (Some(parsed), true, found)
            }
        }
    })?;
    let summaries = parsed.as_ref().map_or(&[][..], |parsed| &parsed.policies[..]);
    Ok(Check {
        ok: !found.iter().any(|one| one.severity == "error"),
        validated,
        policies: summaries.len(),
        temporal_policies: summaries.iter().filter(|one| one.uses_temporal).count(),
        temporal_blocks: summaries.iter().map(|one| one.temporal_count).sum(),
        diagnostics: tuple_of(py, found)?,
    })
}

/// The set laid out as `dogwood format` does; unchanged when it does not parse.
#[pyfunction]
#[pyo3(signature = (policies, /))]
fn format(py: Python<'_>, policies: String) -> PyResult<String> {
    let texts = Texts { policies, policy_schema: None, event_schema: None, macros: None, trace: None };
    texts.within_limits()?;
    run(py, || format_policies(&texts.policies))
}

/// The set as Cedar, with the schema its temporal fields are added to.
///
/// Raises `DogwoodError` when Dogwood refuses a text.
#[pyfunction]
#[pyo3(signature = (policies, policy_schema, *, event_schema=None, macros=None))]
fn lower(
    py: Python<'_>,
    policies: String,
    policy_schema: String,
    event_schema: Option<String>,
    macros: Option<String>,
) -> PyResult<Lowered> {
    let texts = Texts { policies, policy_schema: Some(policy_schema), event_schema, macros, trace: None };
    texts.within_limits()?;
    let done = run(py, || {
        ops::lower_to_cedar(&texts.policies, &texts.schemas(), texts.action_schema())
            .map_err(|error| Diagnostic::all_of(&error, &texts))
    })?;
    let made = done.map_err(|found| refused(py, found))?;
    Ok(Lowered {
        cedar_policies: made.cedar_policies,
        cedar_schema: made.cedar_schema,
        cedar_schema_json: made.cedar_schema_json,
        self_contained: made.self_contained,
        temporal_fields: PyTuple::new(py, made.temporal_fields)?.unbind(),
        decision_kinds: PyTuple::new(py, made.decision_kinds)?.unbind(),
    })
}

/// Decide each decision event of a trace, over the events before it.
///
/// A decision with an evaluation error is a deny. Raises `DogwoodError` when Dogwood refuses a text.
#[pyfunction]
#[pyo3(signature = (policies, trace, policy_schema, *, event_schema=None, macros=None))]
fn replay(
    py: Python<'_>,
    policies: String,
    trace: String,
    policy_schema: String,
    event_schema: Option<String>,
    macros: Option<String>,
) -> PyResult<Replay> {
    let texts =
        Texts { policies, policy_schema: Some(policy_schema), event_schema, macros, trace: Some(trace) };
    texts.within_limits()?;
    let done = run(py, || {
        let log = texts.trace.as_deref().unwrap_or_default();
        // The rule of Dogwood's own bindings: a decision with an evaluation error is a deny.
        dogwood_ops::replay(&texts.policies, &texts.schemas(), texts.action_schema(), log)
            .map_err(|error| Diagnostic::all_of(&error, &texts))
    })?;
    let report = done.map_err(|found| refused(py, found))?;
    let verdicts = report
        .verdicts
        .into_iter()
        .map(|one| {
            let mut rules = one.determining_rules;
            rules.sort_unstable();
            Ok(Verdict {
                index: one.index,
                position: one.position,
                timestamp: one.timestamp,
                allowed: one.verdict == OpVerdict::Allow,
                rules: PyTuple::new(py, rules)?.unbind(),
                errors: PyTuple::new(py, one.errors)?.unbind(),
            })
        })
        .collect::<PyResult<Vec<_>>>()?;
    let rejected = report
        .rejected
        .into_iter()
        .map(|one| Rejected { position: one.position, timestamp: one.timestamp, reason: one.reason })
        .collect();
    Ok(Replay { verdicts: tuple_of(py, verdicts)?, rejected: tuple_of(py, rejected)? })
}

/// Panics on the interpreter's thread, so the tests see what a panic becomes.
#[pyfunction]
fn _panic(py: Python<'_>, said: String) -> PyResult<()> {
    run(py, move || panic!("{said}"))
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    module.add("DOGWOOD_VERSION", DOGWOOD_VERSION)?;
    module.add("DOGWOOD_REVISION", DOGWOOD_REVISION)?;
    module.add("MAX_POLICY_BYTES", MAX_POLICY_BYTES)?;
    module.add("MAX_SCHEMA_BYTES", MAX_SCHEMA_BYTES)?;
    module.add("MAX_TRACE_BYTES", MAX_TRACE_BYTES)?;
    module.add("MAX_TRACE_EVENTS", MAX_TRACE_EVENTS)?;
    module.add("DogwoodError", py.get_type::<DogwoodError>())?;
    module.add("InputTooLarge", py.get_type::<InputTooLarge>())?;
    module.add("EnginePanic", py.get_type::<EnginePanic>())?;
    module.add_class::<Diagnostic>()?;
    module.add_class::<Check>()?;
    module.add_class::<Lowered>()?;
    module.add_class::<Verdict>()?;
    module.add_class::<Rejected>()?;
    module.add_class::<Replay>()?;
    module.add_function(wrap_pyfunction!(check, module)?)?;
    module.add_function(wrap_pyfunction!(format, module)?)?;
    module.add_function(wrap_pyfunction!(lower, module)?)?;
    module.add_function(wrap_pyfunction!(replay, module)?)?;
    module.add_function(wrap_pyfunction!(_panic, module)?)
}
