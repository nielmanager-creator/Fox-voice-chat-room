# FOX VOICE CHAT

An installable Progressive Web App (PWA) for live voice rooms, Couple & Karaoke modes, VIP1–VIP11 perks, animated avatar frames & medals, Agency Center, and the embedded **Jackpot Hero** game.

## Live Hosting with GitHub Pages

1. Create a new repository on GitHub (e.g., `fox-voice-chat`).
2. Push this repository to `main`:
   ```bash
   git remote add origin https://github.com/<YOUR_USERNAME>/fox-voice-chat.git
   git push -u origin main
   ```
3. In your GitHub repository, go to **Settings → Pages → Build and deployment → Source** and select **GitHub Actions**.
4. The included `.github/workflows/deploy-pages.yml` workflow will publish your live PWA at:
   `https://<YOUR_USERNAME>.github.io/fox-voice-chat/`
