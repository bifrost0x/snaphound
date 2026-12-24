package disk

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// physicalVolume is a partition that belongs to an LVM volume group.
type physicalVolume struct {
	name string
	id   string
	v    *volume
	text string // the metadata of the group, empty if this one has no copy
}

func readPhysicalVolume(v *volume) (*physicalVolume, error) {
	if v.size < 1<<20 {
		return nil, nil
	}
	head, err := v.bytes(0, 4*sector)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 4; i++ {
		l := head[i*sector : (i+1)*sector]
		if string(l[:8]) != "LABELONE" || string(l[24:32]) != "LVM2 001" {
			continue
		}
		at := int(le.Uint32(l[20:]))
		if at < 32 || at+40 > sector {
			return nil, nil
		}
		pv := &physicalVolume{id: string(l[at : at+32]), v: v}
		// Two lists of offset and size follow: data areas and metadata areas.
		lists := 0
		for p := at + 40; p+16 <= sector && lists < 2; p += 16 {
			off, size := int64(le.Uint64(l[p:])), int64(le.Uint64(l[p+8:]))
			if off == 0 {
				lists++
				continue
			}
			if lists == 1 && pv.text == "" {
				if pv.text, err = lvmMetadata(v, off, size); err != nil && !errors.Is(err, errCorrupt) {
					return nil, err
				}
			}
		}
		return pv, nil
	}
	return nil, nil
}

func lvmMetadata(v *volume, area, areaSize int64) (string, error) {
	h, err := v.bytes(area, sector)
	if err != nil {
		return "", err
	}
	if string(h[4:20]) != " LVM2 x[5A%r0N*>" {
		return "", errCorrupt
	}
	off, size := int64(le.Uint64(h[40:])), int64(le.Uint64(h[48:]))
	if off < sector || size <= 0 || size > 16<<20 || off >= areaSize || size > areaSize-sector {
		return "", errCorrupt
	}
	// The area is a ring behind its header.
	first := min(size, areaSize-off)
	b, err := v.bytes(area+off, first)
	if err != nil {
		return "", err
	}
	if size > first {
		rest, err := v.bytes(area+sector, size-first)
		if err != nil {
			return "", err
		}
		b = append(b, rest...)
	}
	return strings.TrimRight(string(b), "\x00"), nil
}

// section is a block of LVM's configuration syntax.
type section struct {
	values map[string][]string
	subs   map[string]*section
}

func (s *section) str(k string) string {
	if v := s.values[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s *section) num(k string) int64 {
	n, err := strconv.ParseInt(s.str(k), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

func (s *section) sub(k string) *section {
	if x := s.subs[k]; x != nil {
		return x
	}
	return &section{}
}

func parseLVM(text string) (*section, error) {
	var tokens []string
	for i := 0; i < len(text); {
		switch c := text[i]; {
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c <= ' ' || c == ',':
			i++
		case strings.IndexByte("{}[]=", c) >= 0:
			tokens = append(tokens, string(c))
			i++
		case c == '"':
			t := []byte{'"'}
			for i++; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				t = append(t, text[i])
			}
			tokens = append(tokens, string(t))
			i++
		default:
			j := i
			for j < len(text) && text[j] > ' ' && strings.IndexByte("{}[]=,#\"", text[j]) < 0 {
				j++
			}
			tokens = append(tokens, text[i:j])
			i = j
		}
	}
	pos := 0
	value := func(t string) string { return strings.TrimPrefix(t, "\"") }
	var parse func(depth int) (*section, error)
	parse = func(depth int) (*section, error) {
		s := &section{values: map[string][]string{}, subs: map[string]*section{}}
		if depth > 16 {
			return nil, errCorrupt
		}
		for pos < len(tokens) {
			if tokens[pos] == "}" {
				pos++
				return s, nil
			}
			if pos+2 >= len(tokens) {
				return nil, errCorrupt
			}
			key := value(tokens[pos])
			switch tokens[pos+1] {
			case "{":
				pos += 2
				sub, err := parse(depth + 1)
				if err != nil {
					return nil, err
				}
				s.subs[key] = sub
			case "=":
				pos += 2
				if tokens[pos] != "[" {
					s.values[key] = []string{value(tokens[pos])}
					pos++
					break
				}
				list := []string{}
				for pos++; pos < len(tokens) && tokens[pos] != "]"; pos++ {
					list = append(list, value(tokens[pos]))
				}
				s.values[key] = list
				pos++
			default:
				return nil, errCorrupt
			}
		}
		return s, nil
	}
	return parse(0)
}

// logicalVolumes assembles the groups found on all disks.
func logicalVolumes(pvs []physicalVolume) ([]Volume, error) {
	byID := map[string]*volume{}
	for _, pv := range pvs {
		byID[pv.id] = pv.v
	}
	done := map[string]bool{}
	used := map[string]bool{}
	var out []Volume
	for _, pv := range pvs {
		if pv.text == "" {
			continue
		}
		root, err := parseLVM(pv.text)
		if err != nil {
			continue
		}
		for vgName, vg := range root.subs {
			extent := vg.num("extent_size") * sector
			key := vgName + vg.str("id")
			if extent <= 0 || extent > 1<<40 {
				continue
			}
			for _, p := range vg.sub("physical_volumes").subs {
				used[strings.ReplaceAll(p.str("id"), "-", "")] = true
			}
			if done[key] {
				continue
			}
			done[key] = true
			lvs := vg.sub("logical_volumes").subs
			names := make([]string, 0, len(lvs))
			for n := range lvs {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				lv := lvs[n]
				if !strings.Contains(strings.Join(lv.values["status"], " "), "VISIBLE") {
					continue
				}
				name := vgName + "/" + n
				if len(out) > maxVolumes {
					return nil, errors.New("too many volumes")
				}
				v, problem := lvmVolume(vg, lv, extent, byID)
				if problem != "" {
					out = append(out, Volume{Name: name, Problem: problem})
					continue
				}
				vol, err := probe(name, v)
				if err != nil {
					return nil, err
				}
				if vol != nil {
					out = append(out, *vol)
				}
			}
		}
	}
	for _, pv := range pvs {
		if !used[pv.id] {
			out = append(out, Volume{Name: pv.name, Problem: "the LVM metadata cannot be read"})
		}
	}
	return out, nil
}

func lvmVolume(vg, lv *section, extent int64, pvs map[string]*volume) (*volume, string) {
	n := lv.num("segment_count")
	if n < 1 || n > 1<<16 {
		return nil, "the LVM metadata cannot be read"
	}
	r := &segments{}
	for i := int64(1); i <= n; i++ {
		s := lv.sub(fmt.Sprintf("segment%d", i))
		if s.str("type") != "striped" || s.num("stripe_count") != 1 {
			return nil, "LVM volumes of type " + strconv.Quote(s.str("type")) + " are not supported"
		}
		stripes := s.values["stripes"]
		if len(stripes) != 2 {
			return nil, "the LVM metadata cannot be read"
		}
		p := vg.sub("physical_volumes").sub(stripes[0])
		pv := pvs[strings.ReplaceAll(p.str("id"), "-", "")]
		if pv == nil {
			return nil, "a disk of the LVM volume group is not in the backup"
		}
		first, err := strconv.ParseInt(stripes[1], 10, 64)
		start, count, base := s.num("start_extent"), s.num("extent_count"), p.num("pe_start")
		if err != nil || first < 0 || start < 0 || count <= 0 || base < 0 ||
			start > 1<<40/extent*1024 || count > pv.size/extent || first > pv.size/extent || base > pv.size/sector ||
			start*extent != r.size {
			return nil, "the LVM metadata cannot be read"
		}
		r.list = append(r.list, segment{off: r.size, size: count * extent, r: pv, at: base*sector + first*extent})
		r.size += count * extent
	}
	return newVolume(r, 0, r.size), ""
}

type segment struct {
	off, size int64
	r         io.ReaderAt
	at        int64
}

// segments joins pieces of other volumes.
type segments struct {
	list []segment
	size int64
}

func (s *segments) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		i := sort.Search(len(s.list), func(i int) bool { return s.list[i].off+s.list[i].size > off })
		if i == len(s.list) {
			return done, io.EOF
		}
		g := s.list[i]
		part := p[done:]
		if left := g.off + g.size - off; int64(len(part)) > left {
			part = part[:left]
		}
		n, err := g.r.ReadAt(part, g.at+off-g.off)
		done += n
		off += int64(n)
		if n < len(part) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return done, err
		}
	}
	return done, nil
}
