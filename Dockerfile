FROM php:8.3-apache

# Install PDO MySQL extension and CA certificates for TLS connections (e.g. TiDB Cloud)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && docker-php-ext-install pdo_mysql \
    && rm -rf /var/lib/apt/lists/*

# Enable Apache mod_rewrite for clean URLs
RUN a2enmod rewrite

WORKDIR /var/www/html

# Copy project files into Apache document root
COPY . /var/www/html/

# Ensure Apache owns the application directory
RUN chown -R www-data:www-data /var/www/html

# Bind Apache to Render's runtime PORT (defaults to 10000) and start in foreground
CMD ["sh", "-c", "PORT=${PORT:-10000}; sed -ri \"s/Listen 80/Listen ${PORT}/\" /etc/apache2/ports.conf; sed -ri \"s/:80>/:${PORT}>/\" /etc/apache2/sites-enabled/*.conf; apache2-foreground"]