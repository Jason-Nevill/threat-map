FROM python:3.11-slim

WORKDIR /srv

COPY requirements.txt /srv/requirements.txt
RUN pip install --no-cache-dir -r /srv/requirements.txt

COPY . /srv/api

RUN groupadd -r threatmap && useradd -r -g threatmap threatmap \
    && mkdir -p /data && chown -R threatmap:threatmap /data

USER threatmap
EXPOSE 8000

CMD ["uvicorn", "api.app:app", "--host", "0.0.0.0", "--port", "8000"]
