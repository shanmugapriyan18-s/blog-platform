# Margin Notes, a blogging platform

Needs Node.js 20.6+ and PostgreSQL.

1. `createdb blog` (Windows: `createdb -U postgres blog`, or use pgAdmin)
2. `cp .env.example .env` (Windows: `copy`), then set your database password and a long random JWT_SECRET
3. `npm install`
4. `npm start`, then open http://localhost:3000

## REST API
| Method | Path | Access |
|---|---|---|
| POST | /api/register, /api/login | Public |
| GET | /api/posts, /api/posts/:id | Public |
| POST | /api/posts | Logged in |
| PUT, DELETE | /api/posts/:id | Post owner |
| POST | /api/posts/:id/comments | Logged in |
| DELETE | /api/comments/:id | Comment writer or post owner |

Before going live, add HTTPS and login rate limiting.
