# Python standard library only: there are no packages to fetch, and none at run time.
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080 DATA_DIR=/data
WORKDIR /srv
COPY app/ /srv/app/
# The journal lives here and is kept across a restart of the container.
RUN mkdir -p /data
EXPOSE 8080
CMD ["python", "-m", "app"]
