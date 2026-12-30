package main

import (
    "database/sql"
    "os"
)

func unsafeLookup(db *sql.DB, userInput string) error {
    query := "SELECT * FROM users WHERE name = '" + userInput + "'"
    rows, err := db.Query(query)
    if err != nil {
        return err
    }
    defer rows.Close()
    return nil
}

func main() {
    db, err := sql.Open("sqlite3", ":memory:")
    if err != nil {
        panic(err)
    }
    defer db.Close()
    if err := unsafeLookup(db, os.Args[0]); err != nil {
        panic(err)
    }
}
