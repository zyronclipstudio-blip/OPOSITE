const express = require("express");
const app = express();

app.get("/evaluate", (req, res) => {
    // Intentionally unsafe fixture: request-controlled input reaches eval.
    eval(req.query.code);
    res.send("fixture");
});

module.exports = app;
