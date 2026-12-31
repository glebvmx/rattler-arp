package simulator

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Keep the offline audit self-contained, including in the source archive.
// Changes to the reviewed scope must explicitly change its inventory here.
func TestConformanceMatrix(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	inventory := read("../STANDARDS.md")
	const rfcs = "826 894 903 925 1027 1029 1042 1051 1122 1201 1293 1329 1349 1374 1390 1433 1542 1577 1735 1812 1868 1931 2131 2132 2225 2320 2336 2390 2474 2601 2625 2644 2834 2835 3069 3168 3260 3396 3442 3927 3942 4301 4338 4361 4379 4833 4947 5227 5342 5462 5494 5884 6040 6093 6298 6424 6425 6426 6575 6633 6747 6820 6829 6842 6864 6890 7042 7342 7506 7537 7586 7619 7726 7743 8029 8064 8190 8302 8311 8436 8611 9041 9047 9161 9293 9542 9570 9601 9768"
	for _, n := range strings.Fields(rfcs) {
		if strings.Count(inventory, "\n| ["+n+"](https://www.rfc-editor.org/rfc/rfc"+n+".html) |") != 1 {
			t.Errorf("missing or duplicate RFC %s", n)
		}
	}
	required := map[string]bool{}
	for group, n := range map[string]int{"W": 16, "L": 5, "H": 7, "A": 15, "P": 5, "D": 7, "S": 3, "X": 10} {
		for i := 1; i <= n; i++ {
			required[fmt.Sprintf("%s%02d", group, i)] = true
		}
	}
	tests := map[string]bool{}
	decl := regexp.MustCompile("(?m)^func (Test[[:alnum:]_]+)[(]")
	for _, pattern := range []string{"*_test.go", "../linuxarp/*_test.go", "../host/*_test.go"} {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			for _, m := range decl.FindAllStringSubmatch(read(path), -1) {
				tests[m[1]] = true
			}
		}
	}
	implementation := read("../src/lib.rt")
	fixture := read("../linuxarp/differential_linux_test.go")
	hostFunctions := map[string]bool{}
	hostDecl := regexp.MustCompile("(?m)^func (?:[(][^)]*[)] )?([[:alnum:]_]+)[(]")
	for _, src := range []string{"address", "queue", "policy"} {
		for _, m := range hostDecl.FindAllStringSubmatch(read("../host/"+src+".go"), -1) {
			hostFunctions[m[1]] = true
		}
	}
	proofs := read("../PROOFS.md")
	_, matrix, _ := strings.Cut(read("../CONFORMANCE.md"), "| ID | source_review |")
	matrix, _, _ = strings.Cut(matrix, "\n## ")
	for _, line := range strings.Split(matrix, "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| ---") {
			continue
		}
		fields := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "| "), " |"), " | ")
		if len(fields) != 7 {
			t.Fatalf("invalid row %q", line)
		}
		id, src, req, impl, proof, test, status := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
		if !required[id] || !strings.Contains(src, "](https://") || strings.TrimSpace(req) == "" {
			t.Errorf("duplicate, unknown or incomplete row %q", line)
		}
		delete(required, id)
		switch id {
		case "L03", "L04":
			if status != "UNVERIFIED" && status != "PASS" {
				t.Errorf("%s missing IEEE review status", id)
			}
		case "L02", "L05", "P03", "P04", "P05":
		default:
			if !strings.HasPrefix(id, "X") && status != "PASS" {
				t.Errorf("%s lost coverage", id)
			}
		}
		switch status {
		case "PASS", "PARTIAL", "FAIL":
			if impl == "-" || test == "-" {
				t.Errorf("%s lacks evidence", id)
			}
		case "NOT_APPLICABLE", "UNVERIFIED":
		default:
			t.Errorf("%s invalid status %s", id, status)
		}
		if impl != "-" && !strings.Contains(implementation, "fn "+impl+"(") && !hostFunctions[impl] && !strings.Contains(fixture, "func "+impl+"(") {
			t.Errorf("%s unknown implementation %s", id, impl)
		}
		if proof != "-" && !strings.Contains(proofs, "\n| "+proof+" |") {
			t.Errorf("%s unknown proof %s", id, proof)
		}
		if test != "-" && !tests[test] {
			t.Errorf("%s unknown test %s", id, test)
		}
	}
	if len(required) > 0 {
		t.Errorf("missing rows %v", required)
	}
}
