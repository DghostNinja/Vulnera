package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

var db *sql.DB

func search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	row := db.QueryRow("SELECT * FROM items WHERE name = '" + q + "'")
	_ = row
	fmt.Fprintln(w, "ok")
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	_ = out
	fmt.Fprintln(w, "ok")
}

func fetch(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("url")
	resp, err := http.Get(u)
	if err != nil {
		http.Error(w, "failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	fmt.Fprintln(w, "ok")
}

func download(w http.ResponseWriter, r *http.Request) {
	file := r.URL.Query().Get("file")
	data, _ := os.ReadFile(file)
	_ = data
	fmt.Fprintln(w, "ok")
}

func main() {}
