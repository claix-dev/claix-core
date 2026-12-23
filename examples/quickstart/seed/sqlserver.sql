-- Sample shop for SQL Server. Fictional data. Run as sa against a fresh instance.
IF DB_ID(N'shop') IS NOT NULL
BEGIN
  ALTER DATABASE shop SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
  DROP DATABASE shop;
END
GO
CREATE DATABASE shop;
GO
USE shop;
GO
IF SUSER_ID(N'claix_agent') IS NOT NULL DROP LOGIN claix_agent;
-- Local E2E only: keep the same password as the Postgres/MySQL seeds.
CREATE LOGIN claix_agent WITH PASSWORD = N'claix_agent_dev', CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF;
CREATE USER claix_agent FOR LOGIN claix_agent;
GO
CREATE TABLE dbo.customers (
  id int NOT NULL PRIMARY KEY,
  name nvarchar(200) NOT NULL,
  country nchar(2) NOT NULL,
  blocked bit NOT NULL CONSTRAINT DF_customers_blocked DEFAULT 0,
  credit_limit decimal(12,2) NOT NULL
);
CREATE TABLE dbo.orders (
  id int IDENTITY(1,1) NOT NULL PRIMARY KEY,
  customer_id int NOT NULL REFERENCES dbo.customers (id),
  amount decimal(12,2) NOT NULL,
  status nvarchar(20) NOT NULL CONSTRAINT DF_orders_status DEFAULT N'open',
  created_at datetime2(3) NOT NULL CONSTRAINT DF_orders_created DEFAULT SYSUTCDATETIME()
);
INSERT INTO dbo.customers (id, name, country, blocked, credit_limit) VALUES
  (1, N'Acme Tools', N'ES', 0, 5000),
  (2, N'Globex Retail', N'US', 1, 1000),
  (3, N'Initech Labs', N'DE', 0, 20000);
SET IDENTITY_INSERT dbo.orders ON;
INSERT INTO dbo.orders (id, customer_id, amount, status) VALUES
  (1, 1, 120.00, N'paid'),
  (2, 1, 890.50, N'open'),
  (3, 3, 15400.00, N'paid'),
  (4, 3, 75.25, N'open');
SET IDENTITY_INSERT dbo.orders OFF;
GRANT SELECT ON dbo.customers TO claix_agent;
GRANT SELECT ON dbo.orders TO claix_agent;
GO
