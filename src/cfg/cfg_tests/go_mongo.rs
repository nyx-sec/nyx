use super::*;

fn cfg(src: &str) -> FileCfg {
    parse_to_file_cfg(
        src.as_bytes(),
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    )
}
#[test]
fn mongo_filter_requires_driver_receiver_and_document_position() {
    let src = r#"package catalog
    import store "go.mongodb.org/mongo-driver/v2/mongo"
    import doc "go.mongodb.org/mongo-driver/v2/bson"
    var catalog *store.Collection
    func search(filter doc.M, other Local, term string) {
        catalog.Find(ctx,filter,other)
        other.Find(ctx,filter)
        {catalog:=other;catalog.Find(ctx,filter)}
        x:=catalog
        x.FindOne(ctx,filter)
        catalog.Find(ctx,doc.M{},filter)
        catalog.Find(ctx,term)
    }"#;
    let file = cfg(src);
    let calls: Vec<_> = file
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| has_sink(n, Cap::NOSQL_QUERY))
        .collect();
    assert_eq!(calls.len(), 2);
    for n in calls {
        assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[1][..]));
    }
}

#[test]
fn mongo_bson_roles_follow_keys_and_typed_values() {
    let src = r#"package catalog
    import doc "go.mongodb.org/mongo-driver/bson"
    func shapes(name string, raw doc.M) {
        scalar:=doc.M{"label":name}
        keyed:=doc.M{name:"label"}
        nested:=doc.M{"fixed":raw}
        ordered:=doc.D{{Key:name,Value:"literal"}}
        compare:=doc.M{"label":doc.M{"$eq":name}}
    }"#;
    let file = cfg(src);
    let roles: std::collections::HashMap<_, _> = file
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter_map(|n| Some((n.taint.defines.as_deref()?, n.bson_structure.as_deref()?)))
        .collect();
    for (name, want) in [
        ("scalar", &[][..]),
        ("keyed", &["name"][..]),
        ("nested", &["raw"][..]),
        ("ordered", &["name"][..]),
        ("compare", &[][..]),
    ] {
        assert_eq!(
            roles
                .get(name)
                .map(|v| v.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(want.to_vec()),
            "{name}"
        );
    }
}

#[test]
fn mongo_foreign_package_cannot_supply_collection_type() {
    let file = cfg(r#"package catalog
        import mongo "example.invalid/storage/mongo"
        func search(c *mongo.Collection,filter any){c.Find(ctx,filter)}"#);
    assert!(
        file.bodies
            .iter()
            .flat_map(|b| b.graph.node_weights())
            .all(|n| !has_sink(n, Cap::NOSQL_QUERY))
    );
}

#[test]
fn mongo_writes_separate_keys_from_values_and_package_decoders() {
    let src = r#"package book
        import doc "go.mongodb.org/mongo-driver/bson"
        import wire "encoding/json"
        func change(payload []byte, key string, raw doc.M, foreign Decoder) {
            filter:=doc.M{}
            filter[key]=true
            filter["title"]=key
            filter["nested"]=raw
            wire.Unmarshal(payload,&filter)
            foreign.Unmarshal(payload,&filter)
        }"#;
    let file = cfg(src);
    let nodes: Vec<_> = file
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .collect();
    let writes: Vec<_> = nodes
        .iter()
        .filter(|n| n.call.callee.as_deref() == Some("__index_set__"))
        .filter_map(|n| n.bson_structure.as_ref())
        .map(|s| s.iter().map(String::as_str).collect::<Vec<_>>())
        .collect();
    assert_eq!(writes, vec![vec!["key"], vec![], vec!["raw"]]);
    let decoders: Vec<_> = nodes
        .iter()
        .filter(|n| n.bson_decode_destination == Some(1))
        .filter_map(|n| n.call.callee.as_deref())
        .collect();
    assert_eq!(decoders, vec!["wire.Unmarshal"]);
}

#[test]
fn mongo_package_index_uses_declared_type_alias_and_package_directory() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("index.go");
    std::fs::write(
        &path,
        r#"package shelf
        import store "go.mongodb.org/mongo-driver/v2/mongo"
        type CollectionAlias = store.Collection
        type Separate store.Collection
        var (
            archived *CollectionAlias
            separate *Separate
            storage *store.Database
            current = storage.Collection("records")
        )"#,
    )
    .unwrap();
    let files = vec![path.clone()];
    let packages = crate::cfg::MongoPackages::collect(root.path(), &files).unwrap();
    let globals = packages.names(&path, "shelf").unwrap();
    assert_eq!(
        globals.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["archived", "current"]
    );
    assert!(packages.names(&path, "other").is_none());
}

#[test]
fn mongo_uses_the_lookup_element_type_and_decode_receiver() {
    let file = cfg(r#"package app
        import wire "encoding/json"
        import doc "go.mongodb.org/mongo-driver/bson"
        import "net/http"
        func choose(req *http.Request, key string, known map[string]string, other any) {
            scalar := doc.M{"category": known[key]}
            selected := doc.M{key: true}
            var dynamic doc.M
            wire.NewDecoder(req.Body).Decode(&dynamic)
            other.Decode(&dynamic)
        }"#);
    let nodes: Vec<_> = file
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .collect();
    let roles = |name| {
        nodes
            .iter()
            .find(|n| n.taint.defines.as_deref() == Some(name))
            .unwrap()
            .bson_structure
            .as_ref()
            .unwrap()
    };
    assert!(roles("scalar").is_empty());
    assert!(roles("selected").iter().any(|name| name == "key"));
    assert_eq!(
        nodes
            .iter()
            .filter(|n| n.bson_decode_destination == Some(0))
            .count(),
        1
    );
}
