from app.main import app

client = app.test_client()


def test_search():
    assert client.get("/search?q=lap").json["results"] == ["laptop"]


def test_wrong_password():
    r = client.post("/login", data={"username": "demo", "password": "wrong"})
    assert r.status_code == 401
