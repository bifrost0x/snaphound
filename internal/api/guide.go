package api

import (
	"net/http"
	"strings"

	"github.com/bifrost0x/snaphound/internal/service"
)

func (s *Server) skipStep(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Skip bool `json:"skip"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	step := r.PathValue("step")
	if err := s.Svc.SkipStep(r.Context(), step, in.Skip); err != nil {
		return bad("%s", err.Error())
	}
	detail := "needed"
	if in.Skip {
		detail = "not needed"
	}
	s.audit(r, p, "guide.step", step, detail)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) setZone(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Zone string `json:"zone"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if err := s.Svc.SetZone(r.Context(), in.Zone); err != nil {
		return bad("%s", err.Error())
	}
	s.audit(r, p, "guide.zone", "", in.Zone)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) setLink(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		URL string `json:"url"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	in.URL = strings.TrimSpace(in.URL)
	if err := s.Svc.SetLink(r.Context(), in.URL); err != nil {
		return bad("%s", err.Error())
	}
	s.audit(r, p, "guide.link", "", in.URL)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) setArrived(w http.ResponseWriter, r *http.Request, p *principal) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Arrived bool `json:"arrived"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	c, err := s.Store.Channel(r.Context(), id)
	if err != nil {
		return err
	}
	if err := s.Svc.SetArrived(r.Context(), id, in.Arrived); err != nil {
		return err
	}
	detail := "arrived"
	if !in.Arrived {
		detail = "did not arrive"
	}
	s.audit(r, p, "channel.arrived", "channel:"+c.Name, detail)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}

func (s *Server) pickPractice(w http.ResponseWriter, r *http.Request, _ *principal) error {
	f, err := s.Svc.PickPractice(r.Context())
	if err != nil {
		return err
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"file": f})
	return nil
}

func (s *Server) savePractice(w http.ResponseWriter, r *http.Request, p *principal) error {
	var in struct {
		Workload int64  `json:"workload_id"`
		Path     string `json:"path"`
		OK       bool   `json:"ok"`
	}
	if err := decode(w, r, bodyLimit, &in); err != nil {
		return err
	}
	if in.Path == "" || len(in.Path) > 4096 {
		return bad("the file is missing")
	}
	wl, err := s.Store.Workload(r.Context(), in.Workload)
	if err != nil {
		return err
	}
	if err := s.Svc.SavePractice(r.Context(), service.Practice{Workload: wl.Name, Path: in.Path, OK: in.OK}); err != nil {
		return err
	}
	detail := "opened"
	if !in.OK {
		detail = "could not be opened"
	}
	s.audit(r, p, "restore.practice", "workload:"+wl.Name, detail)
	s.writeJSON(w, http.StatusNoContent, nil)
	return nil
}
