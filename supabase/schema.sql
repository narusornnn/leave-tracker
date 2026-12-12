-- ตารางพนักงาน
create table if not exists employees (
  id text primary key,
  code text unique not null,
  first_name text not null,
  last_name text not null default '',
  sort int not null default 0,
  created_at timestamptz not null default now()
);

-- ตารางวันลาและใบเตือน
create table if not exists leave_records (
  id text primary key,
  emp_id text not null references employees(id) on delete cascade,
  type text not null check (type in ('l1','l2','l3','l4','w1','w2','w3')),
  start_date date not null,
  end_date date not null,
  half boolean not null default false,
  note text not null default '',
  created_at timestamptz not null default now(),
  check (end_date >= start_date)
);
create index if not exists leave_records_emp_idx on leave_records(emp_id, start_date);

-- สิทธิ์: ทุกคนดูได้ แก้ไขได้เฉพาะผู้ที่ล็อกอิน (เจ้าของ)
alter table employees enable row level security;
alter table leave_records enable row level security;
create policy "everyone can read" on employees for select to anon, authenticated using (true);
create policy "owner can write" on employees for all to authenticated using (true) with check (true);
create policy "everyone can read" on leave_records for select to anon, authenticated using (true);
create policy "owner can write" on leave_records for all to authenticated using (true) with check (true);

-- รายชื่อพนักงาน 30 คน
insert into employees (id, code, first_name, last_name, sort) values
('e1','T5915330','วิสิทธิ์','สุขยานุดิษฐ',1),
('e2','T6110919','ปวีณา','ทาธรรมมา',2),
('e3','T6116716','สมเดช','แปลงดี',3),
('e4','T6311316','ทรงศักดิ์','จันทร์เผือก',4),
('e5','T6312203','ประจิตร์','สียางนอก',5),
('e6','T6312206','สมชาย','สังเกิด',6),
('e7','T6313263','อรทัย','กาพย์พิมาย',7),
('e8','T6419122','พรชัย','จันทรา',8),
('e9','T6616480','ลลิตา','เจือจ้อย',9),
('e10','T6618888','ลัดดา','ลาลินทา',10),
('e11','T6642268','ภัทรกร','เสมา',11),
('e12','T6718274','ชาญชัย','ฆ้องศรี',12),
('e13','T6740824','วิเชษฐ์','จันแก้วขาว',13),
('e14','T6018238','นรินทร์','มั่นเจริญ',14),
('e15','T6844649','สุชาดา','ปัชชา',15),
('e16','T6846486','สุดใจ','สินสุพรรณ์',16),
('e17','T6916033','ธีรยุทธ','มั่นคง',17),
('e18','T6916036','พงศกร','นามเย็น',18),
('e19','T6919532','ยุทธนา','แสงจำรูญ',19),
('e20','T6941339','ศักรินทร์','แก้วกำแพง',20),
('e21','T6845900','YE LIN TUN','',21),
('e22','T6846473','SAN L WIN','',22),
('e23','T6846941','SOE MYAT MIN','',23),
('e24','T6916092','KYAW MIN OO','',24),
('e25','T6916110','ZIN MIN HTET SAN','',25),
('e26','T6916112','AYE AYE MAW','',26),
('e27','T6941768','NAING LIN OO','',27),
('e28','T6942461','AUNG AUNG','',28),
('e29','T692460','MAUNG SHAN','',29),
('e30','T6946510','SOE LIN HTIKE','',30)
on conflict (id) do nothing;

-- เปิดสิทธิ์ให้แอปเข้าถึงตาราง (จำเป็นสำหรับโปรเจกต์ที่ไม่เปิด Data API ให้ตารางใหม่อัตโนมัติ)
grant usage on schema public to anon, authenticated;
grant select on public.employees, public.leave_records to anon, authenticated;
grant insert, update, delete on public.employees, public.leave_records to authenticated;
