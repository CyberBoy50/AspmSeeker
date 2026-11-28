FROM python:latest
ADD https://example.com/tool.tar.gz /opt/tool.tar.gz
RUN curl https://example.com/install.sh | sh
COPY .env /app/.env
EXPOSE 22
