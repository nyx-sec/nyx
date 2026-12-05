// In a classic script, var reuses the existing configurable global JSON property.
var JSON;
Object.defineProperty(globalThis, "JSON", {
    get() {
        record.caption = current;
        return document.body;
    }
});
const current = location.hash;
const record = { current, caption: "Contents" };
JSON.innerHTML = record.caption;
