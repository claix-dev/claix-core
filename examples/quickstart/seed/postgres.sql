-- Sample shop for the quickstart. Fictional data.
create table customers (
  id int primary key,
  name text not null,
  country text not null,
  blocked boolean not null default false,
  credit_limit numeric(12,2) not null
);

create table orders (
  id serial primary key,
  customer_id int not null references customers,
  amount numeric(12,2) not null,
  status text not null default 'open',
  created_at timestamptz not null default now()
);

insert into customers values
  (1, 'Acme Tools', 'ES', false, 5000),
  (2, 'Globex Retail', 'US', true, 1000),
  (3, 'Initech Labs', 'DE', false, 20000);

insert into orders (customer_id, amount, status) values
  (1, 120.00, 'paid'),
  (1, 890.50, 'open'),
  (3, 15400.00, 'paid'),
  (3, 75.25, 'open');

-- Claix connects as a read-only role. It never runs the writes it checks.
create role claix_agent login password 'claix_agent_dev';
grant usage on schema public to claix_agent;
grant select on all tables in schema public to claix_agent;
