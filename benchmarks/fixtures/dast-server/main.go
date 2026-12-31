package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "vulnera dast fixture")
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(r.URL.Query().Get("name"))
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Write(data)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			http.Error(w, "sqlite3 syntax error near '" + q + "'", http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(w, "no results")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "APP_ENV=demo")
		fmt.Fprintln(w, "DATABASE_URL=sqlite://demo.db")
	})
	mux.HandleFunc("/rce", func(w http.ResponseWriter, r *http.Request) {
		out, _ := exec.Command("sh", "-c", "echo "+r.URL.Query().Get("cmd")).Output()
		w.Write(out)
	})
	addr := os.Getenv("DAST_FIXTURE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18089"
	}
	fmt.Println("dast fixture listening on", addr)
	_ = http.ListenAndServe(addr, mux)
}
