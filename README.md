<<<<<<< HEAD
# SecureGate

SecureGate is a full-stack MERN account authentication and session security platform.

## Start locally

1. Copy `server/.env.example` to `server/.env` and configure MongoDB, JWT secrets, optional SMTP, and admin seed credentials.
2. Install dependencies:
   ```bash
   npm run install:all
   ```
3. Start MongoDB.
4. Run both applications:
   ```bash
   npm run dev
   ```
5. Open `http://localhost:5173`.

The API runs on `http://localhost:5000` and is available at `/api`.

## Included

- User registration and email OTP verification
- Secure login with temporary account lockout
- Password reset and change workflows
- Short-lived access cookies and rotating refresh sessions
- Session viewing and revocation
- Audit and login event storage
- User profile and security dashboard
- Role-protected administrator dashboard
- Real MongoDB-backed analytics and user management

## Admin setup

Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `server/.env`. SecureGate seeds this controlled administrator account when the server starts if it does not already exist.
=======
# SecureGate
>>>>>>> 3ed624d75caec39b3c5b13f41a00d70a36ba0b24
