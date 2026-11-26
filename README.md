# Ransomware Detection: Cloud Dashboard (read-only)

Read-only Streamlit page that shows incidents reported by the local detection agent.
Detection, explanation (SHAP) and quarantine run on the protected computer; only
incident summaries (file names, risk level, probability, time) are sent here.

Settings (Streamlit "Secrets", never in the code):
- RDS_CLOUD_URL      the Supabase project address (https://YOUR-PROJECT.supabase.co)
- RDS_CLOUD_READ_KEY the public read-only (publishable) key
- RDS_APP_PASSWORD   optional password for the page

Developed for a final-year project. Detection model trained on simulated activity only.
