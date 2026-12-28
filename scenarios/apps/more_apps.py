"""Second false-positive corpus: ordinary programs on widely used packages.

Nothing here hides, hooks or patches anything. All traffic stays on 127.0.0.1.
usage: python more_apps.py KIND [ARG]

  sqlalchemy        ORM application on SQLite: models, relationship, queries in a loop
  pandas            data job: CSV round trip, groupby, merge, rolling window
  sklearn           trains a pipeline and serves predictions in a loop
  boto3 PORT        S3 client; the "service" is a local HTTP server given as endpoint
  scrapy PORT       crawls a local HTTP server slowly
  site PORT         that local HTTP server (standard library only)

Celery, Gunicorn and Ansible are started through their own command lines; see
lab/guest/more_apps_run.sh.
"""
import sys
import time

kind = sys.argv[1]
arg = int(sys.argv[2]) if len(sys.argv) > 2 else 0

if kind == "sqlalchemy":
    from sqlalchemy import ForeignKey, String, create_engine, func, select
    from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

    class Base(DeclarativeBase):
        pass

    class Customer(Base):
        __tablename__ = "customer"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str] = mapped_column(String(40))
        orders: Mapped[list["Order"]] = relationship(back_populates="customer")

    class Order(Base):
        __tablename__ = "orders"
        id: Mapped[int] = mapped_column(primary_key=True)
        total: Mapped[float]
        customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id"))
        customer: Mapped[Customer] = relationship(back_populates="orders")

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add_all(Customer(name=f"c{i}", orders=[Order(total=i * j) for j in range(5)]) for i in range(20))
        s.commit()
        print("ready", flush=True)
        while True:
            s.execute(select(Customer.name, func.sum(Order.total)).join(Order).group_by(Customer.name)).all()
            s.scalars(select(Customer).where(Customer.name.like("c1%"))).first().orders
            s.rollback()
            time.sleep(2)

elif kind == "pandas":
    import io
    import numpy as np
    import pandas as pd

    df = pd.DataFrame({"day": pd.date_range("2026-01-01", periods=400), "shop": np.arange(400) % 7,
                       "sales": np.random.default_rng(1).normal(100, 10, 400)})
    names = pd.DataFrame({"shop": range(7), "city": list("ABCDEFG")})
    print("ready", flush=True)
    while True:
        back = pd.read_csv(io.StringIO(df.to_csv(index=False)), parse_dates=["day"])
        back.merge(names, on="shop").groupby("city")["sales"].agg(["mean", "max"]).round(2)
        back.query("sales > 100").set_index("day")["sales"].rolling(7).mean()
        time.sleep(2)

elif kind == "sklearn":
    from sklearn.datasets import load_iris
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import cross_val_score
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    x, y = load_iris(return_X_y=True)
    model = make_pipeline(StandardScaler(), RandomForestClassifier(n_estimators=20, random_state=0))
    cross_val_score(model, x, y, cv=3)
    model.fit(x, y)
    print("ready", flush=True)
    while True:
        model.predict_proba(x[:10])
        time.sleep(2)

elif kind == "boto3":
    import boto3
    from botocore.config import Config
    s3 = boto3.client("s3", region_name="us-east-1", endpoint_url=f"http://127.0.0.1:{arg}",
                      aws_access_key_id="FAKEKEY", aws_secret_access_key="FAKESECRET",
                      config=Config(retries={"max_attempts": 1}, s3={"addressing_style": "path"}))
    print("ready", flush=True)
    while True:
        body = s3.get_object(Bucket="bucket", Key="report.txt")["Body"].read()
        assert body
        s3.generate_presigned_url("get_object", Params={"Bucket": "bucket", "Key": "report.txt"})
        time.sleep(2)

elif kind == "scrapy":
    import scrapy
    from scrapy.crawler import CrawlerProcess

    class Pages(scrapy.Spider):
        name = "pages"
        start_urls = [f"http://127.0.0.1:{arg}/page/0"]

        def parse(self, response):
            yield {"url": response.url, "title": response.css("title::text").get()}
            for href in response.css("a::attr(href)").getall():
                yield response.follow(href, self.parse)

    print("ready", flush=True)
    proc = CrawlerProcess({"DOWNLOAD_DELAY": 1, "LOG_LEVEL": "WARNING", "TELNETCONSOLE_ENABLED": True})
    proc.crawl(Pages)
    proc.start()

elif kind == "site":
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            n = self.path.rsplit("/", 1)[-1]
            nxt = int(n) + 1 if n.isdigit() else 0
            data = f"<title>page {n}</title><a href='/page/{nxt}'>next</a>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    print("ready", flush=True)
    ThreadingHTTPServer(("127.0.0.1", arg), Handler).serve_forever()
