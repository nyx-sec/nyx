use super::*;
use crate::cfg::GoDecodeTarget;

fn go_cfg(src: &str) -> FileCfg {
    parse_to_file_cfg(
        src.as_bytes(),
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    )
}

/// The nodes of every body whose callee ends with `suffix`.
fn decode_nodes(file_cfg: &FileCfg, suffix: &str) -> Vec<NodeInfo> {
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| {
            n.call
                .callee
                .as_deref()
                .is_some_and(|c| c.ends_with(suffix))
        })
        .cloned()
        .collect()
}

fn deser_sink(file_cfg: &FileCfg, suffix: &str) -> Option<NodeInfo> {
    decode_nodes(file_cfg, suffix)
        .into_iter()
        .find(|n| has_sink(n, Cap::DESERIALIZE))
}

#[test]
fn go_unmarshal_into_untyped_map_is_low_deser_sink() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"net/http"
	"io"
)
func h(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var doc map[string]interface{}
	json.Unmarshal(body, &doc)
}
"#,
    );
    let n = deser_sink(&cfg, "Unmarshal").expect("untyped decode is a sink");
    assert_eq!(n.call.sink_payload_args, Some(vec![0]));
    assert_eq!(n.call.go_decode_target, Some(GoDecodeTarget::Untyped));
}

#[test]
fn go_unmarshal_into_concrete_struct_is_not_a_sink() {
    let cfg = go_cfg(
        r#"package p
import "encoding/json"
type Order struct {
	ID    int
	Items []string
}
func h(body []byte) {
	var o Order
	json.Unmarshal(body, &o)
	p := &Order{}
	json.Unmarshal(body, p)
	var list []Order
	json.Unmarshal(body, &list)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_none());
}

#[test]
fn go_decoder_forms_into_interface_are_sinks() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/xml"
	"gopkg.in/yaml.v3"
	"net/http"
)
func a(r *http.Request) {
	dec := xml.NewDecoder(r.Body)
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return
	}
}
func b(r *http.Request) {
	var v any
	yaml.NewDecoder(r.Body).Decode(&v)
}
"#,
    );
    let sinks: Vec<NodeInfo> = decode_nodes(&cfg, "Decode")
        .into_iter()
        .filter(|n| has_sink(n, Cap::DESERIALIZE))
        .collect();
    assert_eq!(sinks.len(), 2, "two-step and chained decoder forms");
    for n in &sinks {
        // The decoder receiver carries the document, not an argument.
        assert_eq!(n.call.sink_payload_args, None);
        assert_eq!(n.call.go_decode_target, Some(GoDecodeTarget::Untyped));
    }
}

#[test]
fn go_decode_target_declared_outside_closure() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"net/http"
)
func h(r *http.Request) {
	var result interface{}
	done := make(chan bool)
	go func() {
		json.NewDecoder(r.Body).Decode(&result)
		done <- true
	}()
	<-done
}
"#,
    );
    assert!(deser_sink(&cfg, "Decode").is_some());
}

#[test]
fn go_decode_into_interface_field_is_sink() {
    let cfg = go_cfg(
        r#"package p
import "encoding/json"
type Envelope struct {
	Kind    string
	Payload interface{}
}
func h(body []byte) {
	env := &Envelope{}
	json.Unmarshal(body, &env.Payload)
	json.Unmarshal(body, &env.Kind)
}
"#,
    );
    let sinks: Vec<NodeInfo> = decode_nodes(&cfg, "Unmarshal")
        .into_iter()
        .filter(|n| has_sink(n, Cap::DESERIALIZE))
        .collect();
    assert_eq!(sinks.len(), 1, "only the interface{{}} field");
}

#[test]
fn go_reflect_registry_target_is_type_selecting_sink() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"reflect"
)
var registry = map[string]reflect.Type{}
func h(name string, body []byte) {
	t, ok := registry[name]
	if !ok {
		return
	}
	obj := reflect.New(t).Interface()
	json.Unmarshal(body, obj)
}
"#,
    );
    let n = deser_sink(&cfg, "Unmarshal").expect("reflect-built target is a sink");
    assert_eq!(n.call.go_decode_target, Some(GoDecodeTarget::TypeSelected));
}

#[test]
fn go_reflect_fixed_type_target_is_not_a_sink() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"reflect"
)
type Order struct{ ID int }
func h(body []byte, t reflect.Type) {
	a := reflect.New(reflect.TypeOf(Order{})).Interface()
	json.Unmarshal(body, a)
	b := reflect.New(t).Interface()
	json.Unmarshal(body, b)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_none());
}

#[test]
fn go_decode_into_formal_or_unknown_target_is_not_a_sink() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"net/http"
)
func decodeBody(r *http.Request, v interface{}) error {
	return json.NewDecoder(r.Body).Decode(v)
}
func h(r *http.Request, body []byte) {
	v := lookupTarget()
	json.Unmarshal(body, &v)
}
"#,
    );
    assert!(deser_sink(&cfg, "Decode").is_none());
    assert!(deser_sink(&cfg, "Unmarshal").is_none());
}

#[test]
fn go_decode_package_resolved_through_imports() {
    let aliased = go_cfg(
        r#"package p
import stdjson "encoding/json"
func h(body []byte) {
	var v interface{}
	stdjson.Unmarshal(body, &v)
}
"#,
    );
    assert!(deser_sink(&aliased, "Unmarshal").is_some());

    // A local named `json` is not the package, and a package that merely
    // has the name is not a modelled decoder.
    let shadowed = go_cfg(
        r#"package p
import (
	"encoding/json"
	proto "example.com/json"
)
type codec struct{}
func (codec) Unmarshal(b []byte, v interface{}) error { return nil }
func h(body []byte) {
	_ = json.Valid
	json := codec{}
	var v interface{}
	json.Unmarshal(body, &v)
	proto.Unmarshal(body, &v)
}
"#,
    );
    assert!(deser_sink(&shadowed, "Unmarshal").is_none());
}

#[test]
fn go_decode_passed_to_wrapper_is_sink_of_its_own_operands() {
    let cfg = go_cfg(
        r#"package p
import "encoding/json"
func check(err error, ctx string) {}
func h(body []byte, label string) {
	var v interface{}
	check(json.Unmarshal(body, &v), label)
}
"#,
    );
    let n = deser_sink(&cfg, "check").expect("wrapped decode is a sink");
    assert_eq!(n.call.sink_payload_args, None);
    let reaching = n.call.sink_reaching_uses.expect("names inside the decode");
    assert!(reaching.iter().any(|u| u == "body"));
    assert!(!reaching.iter().any(|u| u == "label"));
}

#[test]
fn go_decode_operands_are_the_document_not_the_target() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"net/http"
)
func h(r *http.Request) {
	var v interface{}
	json.NewDecoder(r.Body).Decode(&v)
	dec := json.NewDecoder(r.Body)
	dec.Decode(&v)
}
"#,
    );
    let sinks: Vec<NodeInfo> = decode_nodes(&cfg, "Decode")
        .into_iter()
        .filter(|n| has_sink(n, Cap::DESERIALIZE))
        .collect();
    assert_eq!(sinks.len(), 2);
    for n in &sinks {
        let reaching = n.call.sink_reaching_uses.as_ref().expect("decode operands");
        assert!(
            !reaching.iter().any(|u| u == "v"),
            "target is written: {reaching:?}"
        );
    }
    let chained = sinks
        .iter()
        .find(|n| n.call.callee.as_deref() != Some("dec.Decode"))
        .expect("chained decode");
    let reaching = chained.call.sink_reaching_uses.as_ref().unwrap();
    assert!(reaching.iter().any(|u| u == "r.Body"));
    // The request body source emitted for the decoder chain.
    assert!(reaching.iter().any(|u| u.starts_with("__nyx_chainsrc_")));
    let two_step = sinks
        .iter()
        .find(|n| n.call.callee.as_deref() == Some("dec.Decode"))
        .expect("two-step decode");
    assert_eq!(
        two_step.call.sink_reaching_uses.as_deref(),
        Some(&["dec".to_string()][..])
    );
}

#[test]
fn go_interface_holding_a_value_is_not_an_untyped_target() {
    let cfg = go_cfg(
        r#"package p
import "encoding/json"
type CreateReq struct{ Name string }
type DeleteReq struct{ ID int }
func a(body []byte, op string) {
	var req interface{}
	if op == "create" {
		req = &CreateReq{}
	} else {
		req = &DeleteReq{}
	}
	json.Unmarshal(body, &req)
}
func b(body []byte) {
	var target interface{} = &CreateReq{}
	json.Unmarshal(body, &target)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_none());

    // The same name assigned in another function does not count.
    let cfg = go_cfg(
        r#"package p
import "encoding/json"
func a() {
	var payload interface{}
	payload = 1
	_ = payload
}
func b(body []byte) {
	var payload interface{}
	json.Unmarshal(body, &payload)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_some());
}

#[test]
fn go_reflect_lookup_by_constant_key_is_not_type_selecting() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"reflect"
)
type Event struct{ Name string }
const eventKind = "event"
var types = map[string]reflect.Type{}
var list = []reflect.Type{}
func h(body []byte) {
	a := reflect.New(types["event"]).Interface()
	json.Unmarshal(body, a)
	b := reflect.New(list[0]).Interface()
	json.Unmarshal(body, b)
	t := types[eventKind]
	c := reflect.New(t).Interface()
	json.Unmarshal(body, c)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_none());
}

#[test]
fn go_decode_type_names_resolve_in_scope() {
    // `Payload` in `h` is the top-level struct, not the alias local to `other`.
    let cfg = go_cfg(
        r#"package p
import "encoding/json"
func other() {
	type Payload = interface{}
	_ = Payload(nil)
}
type Payload struct{ ID int }
func h(body []byte) {
	var p Payload
	json.Unmarshal(body, &p)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_none());

    let cfg = go_cfg(
        r#"package p
import "encoding/json"
func h(body []byte) {
	type Doc map[string]interface{}
	var d Doc
	json.Unmarshal(body, &d)
}
"#,
    );
    assert!(deser_sink(&cfg, "Unmarshal").is_some());
}

#[test]
fn go_nested_decode_reads_the_source_of_its_own_argument() {
    let cfg = go_cfg(
        r#"package p
import (
	"encoding/json"
	"net/http"
)
func check(err error, ctx string) {}
func h(r *http.Request) {
	var v interface{}
	check(json.NewDecoder(r.Body).Decode(&v), r.URL.Path)
}
"#,
    );
    let n = deser_sink(&cfg, "Decode").expect("nested decode is a sink");
    let reaching = n.call.sink_reaching_uses.expect("decode operands");
    // The source emitted for the decode argument is an operand; the one for
    // the second argument, and the target, are not.
    let synth: Vec<&String> = reaching
        .iter()
        .filter(|u| u.starts_with("__nyx_src_"))
        .collect();
    assert_eq!(synth.len(), 1, "{reaching:?}");
    assert!(synth[0].ends_with("_0"), "{reaching:?}");
    assert!(!reaching.iter().any(|u| u.starts_with("__nyx_argsrc_")));
    assert!(!reaching.iter().any(|u| u == "v"));
}

#[test]
fn anonymous_struct_declarations_bind_their_decodable_fields() {
    let cfg = go_cfg(
        r#"package desk
import "encoding/json"
func form(dec *json.Decoder) {
    var first, second struct { Title string; secret string; Ignore string `json:"-"` }
    dec.Decode(&first)
    dec.Decode(&second)
}"#,
    );
    let calls = decode_nodes(&cfg, "Decode");
    assert_eq!(calls.len(), 2);
    for (call, name) in calls.iter().zip(["first", "second"]) {
        let writes: Vec<_> = cfg
            .bodies
            .iter()
            .flat_map(|body| body.graph.node_weights())
            .filter(|n| n.ast.span == call.ast.span && n.call.callee.is_none())
            .filter_map(|n| n.taint.defines.as_deref())
            .collect();
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert!(writes[0].ends_with(&format!(".{name}.Title")), "{writes:?}");
    }
}
