package filters

import (
	"context"
	"encoding/json"
	doc "go.mongodb.org/mongo-driver/bson"
	driver "go.mongodb.org/mongo-driver/mongo"
	"io"
	"net/http"
)

func selectNotice(collection *driver.Collection, request *http.Request) {
	name := request.FormValue("field")
	plain := request.FormValue("value")
	filter := doc.M{name: plain}
	collection.Find(context.Background(), filter)
}

func selectStableField(collection *driver.Collection, request *http.Request) {
	plain := request.FormValue("value")
	filter := doc.M{"name": plain}
	collection.FindOne(context.Background(), filter)
}

func searchDecoded(collection *driver.Collection, request *http.Request) {
	data, err := io.ReadAll(request.Body)
	if err != nil {
		return
	}
	var filter doc.M
	if err := json.Unmarshal(data, &filter); err != nil {
		return
	}
	collection.FindOne(request.Context(), filter)
}

func searchLocalDocument(collection *driver.Collection, request *http.Request) {
	var filter doc.M
	json.Unmarshal([]byte("{}"), &filter)
	collection.FindOne(request.Context(), filter)
}

func searchBySelectedField(collection *driver.Collection, request *http.Request) {
	filter := doc.M{}
	alias := filter
	field := request.FormValue("field")
	alias[field] = true
	collection.FindOne(request.Context(), filter)
}

func searchByStoredValue(collection *driver.Collection, request *http.Request) {
	filter := doc.M{}
	filter["title"] = request.FormValue("title")
	collection.FindOne(request.Context(), filter)
}

func searchAnyTitle(collection *driver.Collection, request *http.Request) {
	title := request.FormValue("title")
	filter := doc.M{"$or": []doc.M{{"title": title}}}
	collection.FindOne(request.Context(), filter)
}

func searchAnyField(collection *driver.Collection, request *http.Request) {
	field := request.FormValue("field")
	filter := doc.M{"$or": []doc.M{{field: "notice"}}}
	collection.FindOne(request.Context(), filter)
}

func searchByInlineKey(collection *driver.Collection, request *http.Request) {
	filter := doc.M{request.FormValue("field"): "notice"}
	collection.FindOne(request.Context(), filter)
}

func searchByInlineValue(collection *driver.Collection, request *http.Request) {
	filter := doc.M{"title": request.FormValue("title")}
	collection.FindOne(request.Context(), filter)
}

func searchByZone(collection *driver.Collection, request *http.Request, zones map[string]string) {
	key := request.FormValue("zone")
	filter := doc.M{"zone": zones[key]}
	collection.FindOne(request.Context(), filter)
}

type displayRecord struct{}

func (displayRecord) FormValue(_ string) string { return "zone" }

func viewRecord(collection *driver.Collection, r displayRecord) {
	field := r.FormValue("field")
	collection.FindOne(context.Background(), doc.M{field: true})
}

func byRequestField(collection *driver.Collection, request *http.Request) {
	fields := doc.M{}
	alias := fields
	alias[request.FormValue("field")] = true
	collection.Find(request.Context(), fields)
}

func byOrderedField(collection *driver.Collection, request *http.Request) {
	collection.FindOne(request.Context(), doc.D{{Key: request.FormValue("field"), Value: "blue"}})
}

func byRequestDocument(collection *driver.Collection, request *http.Request) {
	var fields doc.M
	if err := json.NewDecoder(request.Body).Decode(&fields); err != nil {
		return
	}
	collection.FindOne(request.Context(), fields)
}
