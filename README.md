# FOX Voice Chat Backend

Persistent REST + WebSocket backend for **FOX VOICE CHAT** (`https://nielmanager-creator.github.io/Fox-voice-chat-room/`).

## Features
- **Permanent Accounts (No Expiration)**: Google, Facebook, Email/Password (`scrypt` hashed), and 6-Digit Account ID login stored persistently in `data/db.json`.
- **Admin Panel API (`nielmanager@gmail.com` only)**: Issue Frames, Rides, VIP1–VIP11, Coins, and Password Resets; manage Agencies, Country Coin Sellers, and Manager Hiring openings/applications.
- **Host Center, Coin Sellers & Manager Hiring**: Country-filtered Coin Sellers and All-Country Manager Hiring endpoints.
- **Real-Time Room WebSocket (`/ws`)**: Broadcasts live room chat, gifts, and seat events across connected users.

## Quick Start (Local)
```bash
npm install
TOKEN_SECRET="your-secret-key" npm start
```
Server runs on `http://localhost:3001`.

## Free Cloud Deployment (Render / Railway)
1. Push this `backend/` folder to a GitHub repository.
2. Create a **New Web Service** on Render or Railway:
   - **Build Command**: `npm install`
   - **Start Command**: `npm start`
   - **Environment Variable**: `TOKEN_SECRET` = any random secret string
3. Copy your deployed HTTPS URL (e.g. `https://fox-voice-backend.onrender.com`) and paste it into **Configure Backend Server URL** on the FOX Voice Chat login screen (or set `DEFAULT_BACKEND_URL` in `index.html`).
