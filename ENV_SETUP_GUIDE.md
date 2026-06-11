# Environment Variables Setup Guide for Intshuba

## Overview
This guide helps you configure environment variables for deploying Intshuba to Render or other cloud platforms.

---

## 📋 Step 1: Understand Environment Variables

Environment variables are configuration values that:
- ✅ Keep sensitive data **secure** (API keys, secrets)
- ✅ Allow **different settings** for dev/production
- ✅ Are **not committed** to version control
- ✅ Are **set on the deployment platform**

---

## 🚀 Step 2: Local Development Setup

### 2a. Install python-dotenv
```bash
pip install python-dotenv
```

### 2b. Create `.env` file (LOCAL ONLY - Never commit!)
```bash
cp .env.example .env
```

### 2c. Edit `.env` with your values
```bash
FLASK_ENV=development
SECRET_KEY=your-super-secret-key-12345
DEBUG=True
PORT=5000
```

### 2d. Run locally
```bash
python intshuba.py
```

---

## ☁️ Step 3: Setup on Render (Deployment)

### 3a. Go to Render Dashboard
1. Log in to [render.com](https://render.com)
2. Select your **Intshuba** Web Service
3. Click **"Environment"** tab

### 3b. Add Environment Variables

Click **"Add Environment Variable"** and enter these:

#### **Required Variables:**
| Variable | Value | Example |
|----------|-------|---------|
| `FLASK_ENV` | `production` | production |
| `SECRET_KEY` | Generate a strong secret | `openssl rand -hex 32` |
| `HOST` | `0.0.0.0` | 0.0.0.0 |
| `PORT` | `5000` | 5000 |
| `DEBUG` | `False` | False |
| `INTSHUBA_DATA_DIR` | `/tmp/intshuba` | /tmp/intshuba |

#### **Optional Variables (if your app uses them):**
| Variable | Value | Example |
|----------|-------|---------|
| `STRIPE_KEY` | Your Stripe API key | sk_live_xxxxx |
| `GOOGLE_API_KEY` | Your Google API key | AIzaSyxxxxxx |
| `GITHUB_TOKEN` | Your GitHub token | ghp_xxxxxxx |
| `DATABASE_URL` | Your database URL | postgresql://user:pass@host/db |
| `LOG_LEVEL` | Logging level | INFO |

---

## 🔐 Step 4: Generate a Secure SECRET_KEY

Choose ONE method:

### Option A: Using OpenSSL (Recommended)
```bash
openssl rand -hex 32
```
Output: `a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6`

### Option B: Using Python
```python
import secrets
print(secrets.token_hex(32))
```

### Option C: Using Online Generator
- Go to: https://randomkeygen.com/
- Copy the "CodeIgniter Encryption Keys" value

**Copy the generated key and paste it as `SECRET_KEY` in Render**

---

## 🛠️ Step 5: Complete Render Setup

### 5a. Update Build Command
In Render Dashboard, set:
```
Build Command: pip install -r requirements.txt
```

### 5b. Update Start Command
```
Start Command: gunicorn --bind 0.0.0.0:$PORT --workers 4 "intshuba:app"
```

### 5c. Save & Deploy
Click **"Save"** and Render will automatically redeploy with new environment variables.

---

## 🔍 Step 6: Verify Deployment

### Check if environment variables are loaded:
1. Go to Render dashboard → Logs
2. Look for messages confirming env vars are set
3. Test your app: `https://intshubaa-xxxxx.onrender.com`

---

## 📝 Step 7: Common Environment Variables Reference

### Flask Configuration
```
FLASK_ENV          # development, testing, production
FLASK_APP          # intshuba:app
SECRET_KEY         # Random 32-char hex string (REQUIRED)
DEBUG               # True/False (never True in production!)
```

### Server Configuration
```
HOST                # 0.0.0.0 (listen on all interfaces)
PORT                # 5000 (will be overridden by Render)
WORKERS             # Number of gunicorn workers (4 recommended)
```

### Intshuba Specific
```
INTSHUBA_DATA_DIR   # Where data is stored (/tmp/intshuba for cloud)
APP_NAME            # Application name
APP_VERSION         # Version number
```

### Third-party APIs
```
STRIPE_KEY          # Stripe payment API key
GOOGLE_API_KEY      # Google Cloud API key
GITHUB_TOKEN        # GitHub personal access token
DATABASE_URL        # PostgreSQL/MySQL connection string
```

---

## ⚠️ Security Best Practices

1. **NEVER** commit `.env` to GitHub
2. **NEVER** share `SECRET_KEY` publicly
3. **NEVER** use the same key for dev and production
4. **ROTATE** secrets regularly in production
5. **USE** strong, random values for all secrets
6. **RESTRICT** API key permissions to minimum needed
7. **DELETE** old/unused environment variables

---

## 🐛 Troubleshooting

### App won't start
- Check all required variables are set in Render
- Look at deployment logs for error messages
- Verify `SECRET_KEY` is not empty

### "Module not found" errors
- Ensure `requirements.txt` has all dependencies
- Check `config.py` is importing correctly

### Data not persisting
- Render free tier has ephemeral storage
- Files in `/tmp` are deleted on app restart
- For persistent storage, upgrade to Render Postgres

### API key not working
- Verify the key format is correct
- Check the key has required permissions
- Regenerate if necessary

---

## 📚 Next Steps

1. ✅ Create `.env.example` → Done (in repo)
2. ✅ Create `config.py` → Done (in repo)
3. ✅ Create `.gitignore` → Done (in repo)
4. 📝 Add variables to Render dashboard (Step 3)
5. 🚀 Deploy and test
6. ✅ Verify environment variables working

---

## 🆘 Need Help?

- **Render Docs**: https://render.com/docs
- **Flask Config**: https://flask.palletsprojects.com/config/
- **Python dotenv**: https://github.com/theskumar/python-dotenv

---

**Your deployment URL will be**: `https://intshubaa-xxxxx.onrender.com`

After setting environment variables, Render will automatically restart your app with the new configuration! 🎉
