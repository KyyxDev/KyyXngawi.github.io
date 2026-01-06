require('dotenv').config();
const express = require("express");
const cors = require("cors");
const db = require("./database.js");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const path = require("path");

const app = express();
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));
app.use(express.static(path.join(__dirname, '../frontend')));

const JWT_SECRET = process.env.JWT_SECRET;

// Konfigurasi Multer untuk penyimpanan file
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, 'uploads/')
  },
  filename: function (req, file, cb) {
    cb(null, Date.now() + path.extname(file.originalname))
  }
});

const fileFilter = (req, file, cb) => {
    const allowedTypes = /pdf|doc|docx/;
    const mimetype = allowedTypes.test(file.mimetype);
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());

    if (mimetype && extname) {
        return cb(null, true);
    }
    cb("Error: File upload only supports the following filetypes - " + allowedTypes);
}

const upload = multer({ storage: storage, fileFilter: fileFilter });

// Middleware untuk verifikasi token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (token == null) return res.sendStatus(401);

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// Middleware untuk otorisasi guru
const authorizeTeacher = (req, res, next) => {
    if (req.user.role !== 'teacher') {
        return res.status(403).send('Forbidden: Access is restricted to teachers');
    }
    next();
};

// API endpoint
app.get("/api/schedules", (req, res, next) => {
    const sql = "select * from Schedules"
    const params = []
    db.all(sql, params, (err, rows) => {
        if (err) {
          res.status(400).json({"error":err.message});
          return;
        }
        res.json({
            "message":"success",
            "data":rows
        })
      });
});

app.post("/api/login/", (req, res, next) => {
    const { username, password } = req.body;
    const sql = "select * from Users where username = ?"
    const params = [username]
    db.get(sql, params, (err, row) => {
        if (err) {
            res.status(400).json({"error":err.message});
            return;
        }
        if (!row || !bcrypt.compareSync(password, row.password)) {
            return res.status(400).json({"error": "Invalid credentials"});
        }
        const token = jwt.sign({ id: row.id, username: row.username, role: row.role }, JWT_SECRET, { expiresIn: '1h' });
        res.json({
            "message": "success",
            "token": token,
            "user": {
                "id": row.id,
                "username": row.username,
                "role": row.role
            }
        })
    });
});

app.post('/api/schedules', authenticateToken, authorizeTeacher, upload.single('schedule'), (req, res) => {
  const { filename } = req.body;
  const filepath = req.file.path;

  const sql = 'INSERT INTO Schedules (filename, filepath) VALUES (?,?)'
  const params = [filename, filepath]
  db.run(sql, params, function(err, result) {
    if (err){
        res.status(400).json({"error": err.message})
        return;
    }
    res.json({
        "message": "success",
        "data": {
            "id" : this.lastID,
            "filename": filename,
            "filepath": filepath
        }
    })
  });
});

app.delete('/api/schedules/:id', authenticateToken, authorizeTeacher, (req, res) => {
  const { id } = req.params;
  const sql = 'DELETE FROM Schedules WHERE id = ?'
  db.run(sql, id, function(err, result) {
    if (err){
        res.status(400).json({"error": err.message})
        return;
    }
    res.json({"message":`Schedule ${id} has been deleted`})
  });
});

// Default response for any other request
app.use(function(req, res){
    res.status(404).send('Not Found');
});

// Start server
const HTTP_PORT = 8000;
app.listen(HTTP_PORT, () => {
    console.log("Server running on port %PORT%".replace("%PORT%",HTTP_PORT))
});
