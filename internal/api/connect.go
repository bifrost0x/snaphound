package api

import (
	"context"
	"net/http"
	"path/filepath"
	"time"

	"github.com/bifrost0x/snaphound/internal/source"
)

// The calls in this file take work out of adding a source. None of them
// stores anything.

type foundSource struct {
	source.Found
	// Connected means that a source reads this place already.
	Connected bool `json:"connected"`
	// SameName means that a source reads a datastore of this name. Whether it
	// is this one cannot be told: servers may use the same names.
	SameName bool `json:"same_name,omitempty"`
}

func (s *Server) discoverSources(w http.ResponseWriter, r *http.Request, _ *principal) error {
	used, stores, err := s.connected(r.Context())
	if err != nil {
		return err
	}
	found, partial := s.Svc.Discover(r.Context())
	out := make([]foundSource, len(found))
	for i, f := range found {
		out[i] = foundSource{f, used[f.Path], f.Kind == "pbs" && stores[f.Values["datastore"]]}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"found": out, "partial": partial, "roots": s.Svc.Roots()})
	return nil
}

// connected tells which folders and which datastores a source reads already.
// Those on other machines are named by source.SFTPKey.
func (s *Server) connected(ctx context.Context) (folders, stores map[string]bool, err error) {
	existing, err := s.Store.Sources(ctx)
	if err != nil {
		return nil, nil, err
	}
	folders, stores = map[string]bool{}, map[string]bool{}
	for _, src := range existing {
		if p := source.LocalDir(src.Config); p != "" {
			folders[realPath(p)] = true
		} else if key := source.SFTPKey(src.Config, src.Config["path"]); key != "" {
			folders[key] = true
		}
		if src.Kind == "pbs" {
			stores[src.Config["datastore"]] = true
		}
	}
	return folders, stores, nil
}

// browseFolders lists the folders in one directory below the allowed roots,
// for choosing where a backup is.
func (s *Server) browseFolders(w http.ResponseWriter, r *http.Request, _ *principal) error {
	dir := r.URL.Query().Get("path")
	if dir == "roots" {
		dir = ""
	}
	list, err := s.Svc.Browse(dir)
	if err != nil {
		return bad("%s", err)
	}
	used, _, err := s.connected(r.Context())
	if err != nil {
		return err
	}
	s.writeFolders(w, list, func(p string) bool { return used[p] })
	return nil
}

func (s *Server) writeFolders(w http.ResponseWriter, list source.Folders, used func(string) bool) {
	connected := []string{}
	add := func(p string, found *source.Found) {
		if used(p) || found != nil && used(found.Path) {
			connected = append(connected, p)
		}
	}
	for _, f := range list.Folders {
		add(f.Path, f.Found)
	}
	add(list.Path, list.Found)
	s.writeJSON(w, http.StatusOK, struct {
		source.Folders
		// Connected lists the folders shown here that a source reads already.
		Connected []string `json:"connected"`
	}{list, connected})
}

// realPath spells a local directory the way the search does.
func realPath(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return filepath.Clean(p)
}

func (s *Server) pbsCertificate(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Server string `json:"server"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	s.audit(r, p, "source.certificate", "server:"+in.Server, "pbs")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	cert, err := source.PBSCertificate(ctx, in.Server)
	if err != nil {
		return bad("%s", err.Error())
	}
	s.writeJSON(w, http.StatusOK, cert)
	return nil
}

func (s *Server) pbsDatastores(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Server      string `json:"server"`
		Fingerprint string `json:"fingerprint"`
		TokenID     string `json:"token_id"`
		TokenSecret string `json:"token_secret"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	s.audit(r, p, "source.datastores", "server:"+in.Server, "pbs")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	stores, err := source.PBSDatastores(ctx,
		map[string]string{"server": in.Server, "fingerprint": in.Fingerprint, "token_id": in.TokenID},
		map[string]string{"token_secret": in.TokenSecret})
	if err != nil {
		return bad("%s", err.Error())
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"datastores": stores})
	return nil
}

func (s *Server) sftpHostKey(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Host string `json:"host"`
		Port string `json:"port"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	s.audit(r, p, "source.hostkey", "server:"+in.Host, "sftp")
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	key, err := source.SFTPHostKey(ctx, in.Host, in.Port)
	if err != nil {
		return bad("%s", err.Error())
	}
	s.writeJSON(w, http.StatusOK, key)
	return nil
}

// sftpFolders lists the folders on another machine, for choosing where a
// backup is.
func (s *Server) sftpFolders(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Host     string `json:"host"`
		Port     string `json:"port"`
		HostKey  string `json:"host_key"`
		Username string `json:"username"`
		Password string `json:"password"`
		SSHKey   string `json:"ssh_key"`
		Path     string `json:"path"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	s.audit(r, p, "source.folders", "server:"+in.Host, "sftp")
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	cfg := map[string]string{"storage": "sftp", "host": in.Host, "port": in.Port, "host_key": in.HostKey, "username": in.Username}
	list, err := source.SFTPFolders(ctx, cfg, map[string]string{"password": in.Password, "ssh_key": in.SSHKey}, in.Path)
	if err != nil {
		return bad("%s", err.Error())
	}
	used, _, err := s.connected(r.Context())
	if err != nil {
		return err
	}
	s.writeFolders(w, list, func(p string) bool { return used[source.SFTPKey(cfg, p)] })
	return nil
}
