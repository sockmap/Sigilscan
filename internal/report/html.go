package report

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

var ErrNoReportUI = errors.New("this build has no HTML report: run npm run build in the ui folder, then build Sigilscan again")

const (
	dataSlot   = `<script id="sigilscan-report" type="application/json"></script>`
	policySlot = `<meta name="sigilscan-policy">`
)

func HTML(document Document) ([]byte, error) {
	template, err := fs.ReadFile(embedded, "dist/index.html")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoReportUI
	}
	if err != nil {
		return nil, err
	}
	return renderHTML(string(template), document)
}

func renderHTML(template string, document Document) ([]byte, error) {
	if strings.Count(template, dataSlot) != 1 || strings.Count(template, policySlot) != 1 {
		return nil, errors.New("the HTML report template has no place for the data")
	}
	data, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	policy := `<meta http-equiv="Content-Security-Policy" content="` + contentPolicy(template) + `">`
	filledSlot := strings.Replace(dataSlot, "></script>", ">"+string(data)+"</script>", 1)
	head, tail, _ := strings.Cut(template, dataSlot)
	page := strings.Replace(head, policySlot, policy, 1) + filledSlot + strings.Replace(tail, policySlot, policy, 1)
	return []byte(page), nil
}

func contentPolicy(template string) string {
	var hashes []string
	for _, script := range inlineScripts(template) {
		sum := sha256.Sum256([]byte(script))
		hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	return "default-src 'none'; script-src " + strings.Join(hashes, " ") +
		"; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'"
}

func inlineScripts(template string) []string {
	var scripts []string
	rest := template
	for {
		_, after, found := strings.Cut(rest, `<script type="module"`)
		if !found {
			return scripts
		}
		_, body, opened := strings.Cut(after, ">")
		script, remaining, closed := strings.Cut(body, "</script>")
		if !opened || !closed {
			return scripts
		}
		scripts = append(scripts, script)
		rest = remaining
	}
}
