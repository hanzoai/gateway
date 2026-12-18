// Copyright © 2026 Hanzo AI. Apache-2.0 License.

// Command zap-adapter-gen generates zero-JSON typed Go ZAP binary codecs and
// edge.OpAdapter implementations from .zap schema files.
//
// Usage:
//
//	go run ./cmd/zap-adapter-gen -in schema/gateway.zap -pkg edge -out edge/gateway_ops_gen.go
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"os"
	"regexp"
	"strings"
)

type fieldSpec struct {
	Type   string
	Name   string
	GoName string
	Offset int
	Width  int
}

type messageSpec struct {
	Name     string
	Fields   []fieldSpec
	SlotSize int
}

type methodSpec struct {
	Service  string
	Name     string
	Request  string
	Response string
}

type schemaSpec struct {
	Package  string
	Messages []messageSpec
	Methods  []methodSpec
}

var (
	rePkg    = regexp.MustCompile(`^package\s+([A-Za-z0-9_.]+)\s*;`)
	reSvc    = regexp.MustCompile(`^(?:service|interface)\s+([A-Za-z0-9_]+)\s*\{`)
	reMsg    = regexp.MustCompile(`^(?:message|struct)\s+([A-Za-z0-9_]+)\s*\{`)
	reMethod = regexp.MustCompile(`^([A-Za-z0-9_]+)\s*\(\s*([A-Za-z0-9_]*)\s*\)\s*->\s*([A-Za-z0-9_]+)\s*;`)
	reField  = regexp.MustCompile(`^([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s*=\s*\d+\s*;`)
)

func main() {
	inPath := flag.String("in", "", "path to .zap schema file")
	outPath := flag.String("out", "", "path to generated .go file (default stdout)")
	pkgName := flag.String("pkg", "edge", "Go package name")
	flag.Parse()

	if *inPath == "" {
		fmt.Fprintln(os.Stderr, "zap-adapter-gen: -in is required")
		os.Exit(2)
	}
	src, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zap-adapter-gen: read %s: %v\n", *inPath, err)
		os.Exit(1)
	}
	spec, err := parseSchema(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zap-adapter-gen: parse %s: %v\n", *inPath, err)
		os.Exit(1)
	}
	code, err := generate(*pkgName, *inPath, spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zap-adapter-gen: generate: %v\n", err)
		os.Exit(1)
	}
	if *outPath == "" {
		_, _ = os.Stdout.Write(code)
		return
	}
	if err := os.WriteFile(*outPath, code, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "zap-adapter-gen: write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
}

func parseSchema(src []byte) (schemaSpec, error) {
	var spec schemaSpec
	var curSvc string
	var curMsg *messageSpec

	sc := bufio.NewScanner(bytes.NewReader(src))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := rePkg.FindStringSubmatch(line); m != nil {
			spec.Package = m[1]
			continue
		}
		if m := reSvc.FindStringSubmatch(line); m != nil {
			curSvc = m[1]
			continue
		}
		if m := reMsg.FindStringSubmatch(line); m != nil {
			msg := messageSpec{Name: m[1]}
			if strings.HasSuffix(line, "}") {
				layoutMessage(&msg)
				spec.Messages = append(spec.Messages, msg)
			} else {
				curMsg = &msg
			}
			continue
		}
		if line == "}" {
			if curMsg != nil {
				layoutMessage(curMsg)
				spec.Messages = append(spec.Messages, *curMsg)
				curMsg = nil
			} else {
				curSvc = ""
			}
			continue
		}
		if curSvc != "" {
			if m := reMethod.FindStringSubmatch(line); m != nil {
				spec.Methods = append(spec.Methods, methodSpec{
					Service:  curSvc,
					Name:     m[1],
					Request:  m[2],
					Response: m[3],
				})
				continue
			}
		}
		if curMsg != nil {
			if m := reField.FindStringSubmatch(line); m != nil {
				curMsg.Fields = append(curMsg.Fields, fieldSpec{
					Type:   m[1],
					Name:   m[2],
					GoName: toExported(m[2]),
				})
				continue
			}
		}
	}
	if err := sc.Err(); err != nil {
		return spec, err
	}
	return spec, nil
}

func layoutMessage(m *messageSpec) {
	off := 0
	for i := range m.Fields {
		align, width := zapTypeLayout(m.Fields[i].Type)
		if rem := off % align; rem != 0 {
			off += align - rem
		}
		m.Fields[i].Offset = off
		m.Fields[i].Width = width
		off += width
	}
	if rem := off % 8; rem != 0 {
		off += 8 - rem
	}
	if off == 0 {
		off = 8
	}
	m.SlotSize = off
}

func zapTypeLayout(t string) (align, width int) {
	switch t {
	case "bool", "uint8", "int8":
		return 1, 1
	case "uint16", "int16":
		return 2, 2
	case "uint32", "int32", "float32":
		return 4, 4
	case "uint64", "int64", "float64":
		return 8, 8
	case "string", "text", "bytes":
		return 8, 8
	default:
		return 8, 8
	}
}

func goTypeFor(t string) string {
	switch t {
	case "bool":
		return "bool"
	case "uint32":
		return "uint32"
	case "int32":
		return "int32"
	case "uint64":
		return "uint64"
	case "int64":
		return "int64"
	case "float64":
		return "float64"
	case "string", "text":
		return "string"
	case "bytes":
		return "[]byte"
	default:
		return "[]byte"
	}
}

func toExported(s string) string {
	parts := strings.Split(s, "_")
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]))
		b.WriteString(p[1:])
	}
	return b.String()
}

func generate(pkgName, inPath string, spec schemaSpec) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by zap-adapter-gen from %s; DO NOT EDIT.\n\n", inPath)
	fmt.Fprintf(&b, "package %s\n\n", pkgName)
	b.WriteString("import (\n")
	b.WriteString("\t\"encoding/json\"\n")
	b.WriteString("\t\"fmt\"\n")
	b.WriteString("\t\"io\"\n")
	b.WriteString("\t\"net/http\"\n")
	b.WriteString("\t\"strings\"\n\n")
	b.WriteString("\tzaplib \"lux.network/zap\"\n")
	b.WriteString(")\n\n")

	for _, m := range spec.Messages {
		fmt.Fprintf(&b, "// %s is the generated zero-JSON ZAP binary message from %s.\n", m.Name, inPath)
		fmt.Fprintf(&b, "type %s struct {\n", m.Name)
		for _, f := range m.Fields {
			fmt.Fprintf(&b, "\t%s %s `json:%q`\n", f.GoName, goTypeFor(f.Type), f.Name)
		}
		b.WriteString("}\n\n")

		fmt.Fprintf(&b, "// EncodeZAP serializes %s directly into a zero-JSON lux.network/zap binary message.\n", m.Name)
		fmt.Fprintf(&b, "func (m *%s) EncodeZAP() []byte {\n", m.Name)
		fmt.Fprintf(&b, "\tb := zaplib.NewBuilder(%d + 64)\n", m.SlotSize)
		fmt.Fprintf(&b, "\tob := b.StartObject(%d)\n", m.SlotSize)
		for _, f := range m.Fields {
			switch f.Type {
			case "bool":
				fmt.Fprintf(&b, "\tob.SetBool(%d, m.%s)\n", f.Offset, f.GoName)
			case "uint32":
				fmt.Fprintf(&b, "\tob.SetUint32(%d, m.%s)\n", f.Offset, f.GoName)
			case "int32":
				fmt.Fprintf(&b, "\tob.SetInt32(%d, m.%s)\n", f.Offset, f.GoName)
			case "uint64":
				fmt.Fprintf(&b, "\tob.SetUint64(%d, m.%s)\n", f.Offset, f.GoName)
			case "int64":
				fmt.Fprintf(&b, "\tob.SetInt64(%d, m.%s)\n", f.Offset, f.GoName)
			case "float64":
				fmt.Fprintf(&b, "\tob.SetFloat64(%d, m.%s)\n", f.Offset, f.GoName)
			case "string", "text":
				fmt.Fprintf(&b, "\tob.SetText(%d, m.%s)\n", f.Offset, f.GoName)
			case "bytes":
				fmt.Fprintf(&b, "\tob.SetBytes(%d, m.%s)\n", f.Offset, f.GoName)
			}
		}
		b.WriteString("\tob.FinishAsRoot()\n")
		b.WriteString("\treturn b.Finish()\n")
		b.WriteString("}\n\n")

		fmt.Fprintf(&b, "// Decode%s decodes a zero-JSON lux.network/zap binary buffer into %s.\n", m.Name, m.Name)
		fmt.Fprintf(&b, "func Decode%s(raw []byte) (%s, error) {\n", m.Name, m.Name)
		if len(m.Fields) == 0 {
			fmt.Fprintf(&b, "\tif _, err := zaplib.Parse(raw); err != nil {\n\t\treturn %s{}, err\n\t}\n", m.Name)
			fmt.Fprintf(&b, "\treturn %s{}, nil\n}\n\n", m.Name)
			continue
		}
		fmt.Fprintf(&b, "\tmsg, err := zaplib.Parse(raw)\n")
		fmt.Fprintf(&b, "\tif err != nil {\n\t\treturn %s{}, err\n\t}\n", m.Name)
		b.WriteString("\troot := msg.Root()\n")
		fmt.Fprintf(&b, "\treturn %s{\n", m.Name)
		for _, f := range m.Fields {
			switch f.Type {
			case "bool":
				fmt.Fprintf(&b, "\t\t%s: root.Bool(%d),\n", f.GoName, f.Offset)
			case "uint32":
				fmt.Fprintf(&b, "\t\t%s: root.Uint32(%d),\n", f.GoName, f.Offset)
			case "int32":
				fmt.Fprintf(&b, "\t\t%s: root.Int32(%d),\n", f.GoName, f.Offset)
			case "uint64":
				fmt.Fprintf(&b, "\t\t%s: root.Uint64(%d),\n", f.GoName, f.Offset)
			case "int64":
				fmt.Fprintf(&b, "\t\t%s: root.Int64(%d),\n", f.GoName, f.Offset)
			case "float64":
				fmt.Fprintf(&b, "\t\t%s: root.Float64(%d),\n", f.GoName, f.Offset)
			case "string", "text":
				fmt.Fprintf(&b, "\t\t%s: root.Text(%d),\n", f.GoName, f.Offset)
			case "bytes":
				fmt.Fprintf(&b, "\t\t%s: root.Bytes(%d),\n", f.GoName, f.Offset)
			}
		}
		b.WriteString("\t}, nil\n")
		b.WriteString("}\n\n")
	}

	for _, mt := range spec.Methods {
		adapterName := mt.Service + mt.Name + "Adapter"
		opID := mt.Service + "." + mt.Name
		if spec.Package != "" {
			opID = spec.Package + "." + opID
		}
		fmt.Fprintf(&b, "// %s is the generated zero-JSON OpAdapter for %s.\n", adapterName, opID)
		fmt.Fprintf(&b, "type %s struct{}\n\n", adapterName)
		fmt.Fprintf(&b, "func (%s) OpID() string { return %q }\n\n", adapterName, opID)

		fmt.Fprintf(&b, "func (%s) EncodeRequest(r *http.Request, maxBody int64) ([]byte, error) {\n", adapterName)
		b.WriteString("\tif maxBody <= 0 {\n\t\tmaxBody = DefaultMaxBodyBytes\n\t}\n")
		b.WriteString("\tif strings.HasPrefix(r.Header.Get(\"Content-Type\"), ContentTypeZAP) {\n")
		b.WriteString("\t\tif r.Body == nil {\n\t\t\treturn (&" + mt.Request + "{}).EncodeZAP(), nil\n\t\t}\n")
		b.WriteString("\t\traw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))\n")
		b.WriteString("\t\t_ = r.Body.Close()\n")
		b.WriteString("\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n")
		b.WriteString("\t\tif int64(len(raw)) > maxBody {\n\t\t\treturn nil, fmt.Errorf(\"%w (%d bytes)\", ErrBodyTooLarge, maxBody)\n\t\t}\n")
		b.WriteString("\t\tif _, err := Decode" + mt.Request + "(raw); err != nil {\n\t\t\treturn nil, err\n\t\t}\n")
		b.WriteString("\t\treturn raw, nil\n\t}\n")
		fmt.Fprintf(&b, "\tvar req %s\n", mt.Request)
		b.WriteString("\tif r.Body != nil {\n")
		b.WriteString("\t\traw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))\n")
		b.WriteString("\t\t_ = r.Body.Close()\n")
		b.WriteString("\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n")
		b.WriteString("\t\tif int64(len(raw)) > maxBody {\n\t\t\treturn nil, fmt.Errorf(\"%w (%d bytes)\", ErrBodyTooLarge, maxBody)\n\t\t}\n")
		b.WriteString("\t\tif len(raw) > 0 {\n")
		b.WriteString("\t\t\tif err := json.Unmarshal(raw, &req); err != nil {\n\t\t\t\treturn nil, err\n\t\t\t}\n")
		b.WriteString("\t\t}\n\t}\n")
		b.WriteString("\treturn req.EncodeZAP(), nil\n")
		b.WriteString("}\n\n")

		fmt.Fprintf(&b, "func (%s) DecodeResponse(w http.ResponseWriter, accept string, status int, payload []byte) error {\n", adapterName)
		b.WriteString("\tif status == 0 {\n\t\tstatus = http.StatusOK\n\t}\n")
		b.WriteString("\tif strings.Contains(accept, ContentTypeZAP) {\n")
		b.WriteString("\t\tw.Header().Set(\"Content-Type\", ContentTypeZAP)\n")
		b.WriteString("\t\tw.WriteHeader(status)\n")
		b.WriteString("\t\t_, err := w.Write(payload)\n")
		b.WriteString("\t\treturn err\n\t}\n")
		fmt.Fprintf(&b, "\tresp, err := Decode%s(payload)\n", mt.Response)
		b.WriteString("\tif err != nil {\n\t\treturn err\n\t}\n")
		b.WriteString("\tw.Header().Set(\"Content-Type\", \"application/json\")\n")
		b.WriteString("\tw.WriteHeader(status)\n")
		b.WriteString("\treturn json.NewEncoder(w).Encode(resp)\n")
		b.WriteString("}\n\n")
	}

	return format.Source(b.Bytes())
}
