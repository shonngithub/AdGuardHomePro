package dnsrouting

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

const maxProviderBytes = 64 << 20

type ruleSet struct {
	exact map[string]bool
	suffix map[string]bool
	other []matcher
	count int
	strict bool
}

func newRuleSet() *ruleSet {
	return &ruleSet{exact: make(map[string]bool), suffix: make(map[string]bool)}
}

func (s *ruleSet) add(kind, value string) error {
	if value == "" {
		return fmt.Errorf("empty provider rule")
	}
	if s.strict && (kind == "DOMAIN" || kind == "DOMAIN-SUFFIX") {
		for _, r := range Normalize(value) {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
				return fmt.Errorf("invalid domain %q", value)
			}
		}
		if strings.Trim(value, ".") == "" {
			return fmt.Errorf("empty domain")
		}
	}
	switch kind {
	case "DOMAIN":
		s.exact[Normalize(value)] = true
	case "DOMAIN-SUFFIX":
		s.suffix[Normalize(value)] = true
	default:
		m, err := domainMatcher(kind, value)
		if err != nil {
			return err
		}
		s.other = append(s.other, m)
	}
	s.count++
	return nil
}

func (s *ruleSet) match(name string) bool {
	if s.exact[name] {
		return true
	}
	for n := name; n != ""; {
		if s.suffix[n] {
			return true
		}
		_, n, _ = strings.Cut(n, ".")
	}
	for _, m := range s.other {
		if m(name) {
			return true
		}
	}
	return false
}

func loadProvider(p Provider) (matcher, error) {
	if p.URL != "" {
		return nil, fmt.Errorf("remote provider requires a subscription store")
	}
	if !filepath.IsAbs(p.Path) {
		return nil, fmt.Errorf("provider path must be absolute")
	}
	f, err := os.Open(p.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxProviderBytes {
		return nil, fmt.Errorf("provider must be a regular file no larger than 64 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProviderBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProviderBytes {
		return nil, fmt.Errorf("provider too large")
	}
	set, err := parseProvider(p, data)
	if err != nil {
		return nil, err
	}
	return set.match, nil
}

func parseProvider(p Provider, data []byte) (set *ruleSet, err error) {
	set = newRuleSet()
	set.strict = p.URL != ""
	if p.Format == "auto" {
		switch {
		case p.Category != "":
			p.Format = "geosite"
		case bytes.Contains(data, []byte("payload:")):
			p.Format = "yaml"
		default:
			p.Format = "text"
		}
	}
	if p.Format != "geosite" && !utf8.Valid(data) {
		return nil, fmt.Errorf("invalid UTF-8 rule set")
	}
	if p.Behavior == "" {
		p.Behavior = "domain"
	}
	switch p.Format {
	case "geosite":
		err = readGeoSite(data, p.Category, set)
	case "text", "yaml":
		err = readRuleSet(data, p.Format, p.Behavior, set)
	default:
		return nil, fmt.Errorf("unsupported provider format %q", p.Format)
	}
	if err != nil {
		return nil, err
	}
	if set.count == 0 {
		return nil, fmt.Errorf("empty provider")
	}
	return set, nil
}

func readRuleSet(data []byte, format, behavior string, set *ruleSet) error {
	if behavior != "domain" && behavior != "classical" {
		return fmt.Errorf("unsupported behavior %q", behavior)
	}
	add := func(line string) error {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return nil
		}
		if behavior == "classical" {
			kind, value, ok := strings.Cut(line, ",")
			if !ok {
				return fmt.Errorf("invalid classical rule %q", line)
			}
			return set.add(strings.TrimSpace(kind), strings.TrimSpace(value))
		}
		if suffix, ok := strings.CutPrefix(line, "+."); ok && !strings.ContainsAny(suffix, "*+") {
			return set.add("DOMAIN-SUFFIX", suffix)
		}
		if strings.ContainsAny(line, "*+") {
			return fmt.Errorf("unsupported domain wildcard %q; use +.suffix or a classical rule", line)
		}
		return set.add("DOMAIN", line)
	}
	if format == "yaml" {
		var payload struct {
			Payload []string `yaml:"payload"`
		}
		if err := yaml.Unmarshal(data, &payload); err != nil {
			return err
		}
		for _, line := range payload.Payload {
			if err := add(line); err != nil {
				return err
			}
		}
		return nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		if err := add(scanner.Text()); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// protoFields walks a protobuf message without introducing another dependency.
func protoFields(data []byte, visit func(field, wire uint64, value []byte, number uint64) error) error {
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 || tag>>3 == 0 {
			return fmt.Errorf("invalid protobuf tag")
		}
		data = data[n:]
		field, wire := tag>>3, tag&7
		var value []byte
		var number uint64
		switch wire {
		case 0:
			number, n = binary.Uvarint(data)
			if n <= 0 {
				return fmt.Errorf("invalid protobuf varint")
			}
			data = data[n:]
		case 1, 5:
			n = 8
			if wire == 5 {
				n = 4
			}
			if len(data) < n {
				return fmt.Errorf("truncated protobuf field")
			}
			data = data[n:]
		case 2:
			length, size := binary.Uvarint(data)
			if size <= 0 || length > uint64(len(data)-size) {
				return fmt.Errorf("invalid protobuf length")
			}
			data = data[size:]
			value = data[:int(length)]
			data = data[int(length):]
		default:
			return fmt.Errorf("unsupported protobuf wire type %d", wire)
		}
		if err := visit(field, wire, value, number); err != nil {
			return err
		}
	}
	return nil
}

// readGeoSite supports the GeoSiteList / GeoSite / Domain message layout.
func readGeoSite(data []byte, category string, set *ruleSet) error {
	if category == "" || strings.Contains(category, "@") {
		return fmt.Errorf("category required; attribute selectors are not supported yet")
	}
	found := false
	err := protoFields(data, func(field, wire uint64, value []byte, _ uint64) error {
		if field != 1 || wire != 2 {
			return nil
		}
		var code string
		var domains [][]byte
		err := protoFields(value, func(f, w uint64, b []byte, _ uint64) error {
			if f == 1 && w == 2 {
				code = string(b)
			} else if f == 2 && w == 2 {
				domains = append(domains, b)
			}
			return nil
		})
		if err != nil || !strings.EqualFold(code, category) {
			return err
		}
		found = true
		for _, domain := range domains {
			var typ uint64
			var name string
			err = protoFields(domain, func(f, w uint64, b []byte, n uint64) error {
				if f == 1 && w == 0 {
					typ = n
				} else if f == 2 && w == 2 {
					name = string(b)
				}
				return nil
			})
			if err != nil {
				return err
			}
			kinds := [...]string{"DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-SUFFIX", "DOMAIN"}
			if typ >= uint64(len(kinds)) {
				return fmt.Errorf("unsupported geosite domain type %d", typ)
			}
			if err = set.add(kinds[typ], name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("category %q not found", category)
	}
	return nil
}
