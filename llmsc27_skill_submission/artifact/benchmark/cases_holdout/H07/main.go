package main
import "net/http"
func ping() { http.Get("https://api.example.invalid/ping") }
