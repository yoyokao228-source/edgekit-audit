create table public.customer_invoices (
  id uuid primary key,
  user_id uuid references auth.users(id),
  total_cents integer not null
);

create view public.v_customer_invoices as
select * from public.customer_invoices;

create policy "allow_all" on public.customer_invoices
  for all to authenticated
  using (true);
