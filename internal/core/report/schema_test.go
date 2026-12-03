package report_test

import (
	"bytes"
	"embed"
	"testing"

	js "github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed testdata/*.json
var vendored embed.FS

// schema compiles a vendored schema. Nothing is loaded from the network: the
// compiler only knows the resources added here.
func schema(t *testing.T, format string) *js.Schema {
	t.Helper()
	const cdx = "http://cyclonedx.org/schema/"
	root := cdx + "bom-1.6.schema.json"
	resources := map[string]string{
		root:                         "bom-1.6.schema.json",
		cdx + "spdx.schema.json":     "spdx.schema.json",
		cdx + "jsf-0.82.schema.json": "jsf-0.82.schema.json",
	}
	if format == "sarif" {
		root = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
		resources = map[string]string{root: "sarif-schema-2.1.0.json"}
	}
	c := js.NewCompiler()
	c.AssertFormat()
	c.UseLoader(js.SchemeURLLoader{})
	for url, file := range resources {
		b, err := vendored.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := js.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, format string, output []byte) {
	t.Helper()
	if format == "json" {
		return
	}
	doc, err := js.UnmarshalJSON(bytes.NewReader(output))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema(t, format).Validate(doc); err != nil {
		t.Errorf("%s: %v", format, err)
	}
}

func TestOfficialSchemas(t *testing.T) {
	for _, format := range []string{"cbom", "sarif"} {
		t.Run(format, func(t *testing.T) {
			validate(t, format, render(t, input(t), format))
			// The schema really constrains the document.
			if schema(t, format).Validate(map[string]any{"bomFormat": 1, "version": "x"}) == nil {
				t.Error("schema accepts garbage")
			}
		})
	}
}
