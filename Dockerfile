FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir \
    Flask==3.1.3 \
    Flask-SQLAlchemy==3.1.1 \
    Flask-Login==0.6.3 \
    gunicorn==23.0.0

COPY . .

RUN mkdir -p /app/instance /app/logs

EXPOSE 5000

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app:app"]
