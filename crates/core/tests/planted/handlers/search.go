package handlers

import (
	"fmt"
	"html/template"
	"net/http"
	"os/exec"
)

func Search(w http.ResponseWriter, r *http.Request) {
	term := r.FormValue("term")
	notFound := fmt.Sprintf("<b>%s</b> not found", term)
	data := map[string]interface{}{}
	data["term"] = template.HTML(notFound)
	data["title"] = template.HTML("<b>Search</b>")
}

func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func PingSafe(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("ping", "-c", "1", r.FormValue("host")).Output()
	w.Write(out)
}
