const express = require('express');
const { exec, execFile } = require('child_process');
const path = require('path');
const app = express();

app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.query.id);
});

app.get('/user-safe', (req, res) => {
  db.query('SELECT * FROM users WHERE id = ?', [req.query.id]);
});

app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out));
});

app.get('/ping-safe', (req, res) => {
  execFile('ping', ['-c', '1', req.query.host], (err, out) => res.send(out));
});

app.get('/hello', (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`);
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next);
});

app.get('/home', (req, res) => {
  const next = req.query.next;
  res.redirect('/next');
});

app.get('/file', (req, res) => {
  res.sendFile(path.join(__dirname, 'files', req.query.name));
});

app.get('/file-safe', (req, res) => {
  res.sendFile(path.join(__dirname, 'files', path.basename(req.query.name)));
});

app.get('/calc', (req, res) => {
  res.send(String(eval(req.query.expr)));
});

module.exports = app;
