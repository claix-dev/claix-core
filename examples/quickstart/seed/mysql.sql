-- Sample shop for MySQL / MariaDB. Fictional data. Run inside the `shop` database.
create table customers (
  id int primary key,
  name varchar(200) not null,
  country char(2) not null,
  blocked boolean not null default false,
  credit_limit decimal(12,2) not null
);

create table orders (
  id int primary key auto_increment,
  customer_id int not null,
  amount decimal(12,2) not null,
  status varchar(20) not null default 'open',
  created_at timestamp not null default current_timestamp,
  foreign key (customer_id) references customers (id)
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

create user 'claix_agent'@'%' identified by 'claix_agent_dev';
-- SELECT for guard/retrieve reads; PROCESS + TRIGGER so rollback can trust InnoDB metadata.
grant select on shop.* to 'claix_agent'@'%';
grant process, trigger on *.* to 'claix_agent'@'%';
