from fastapi import FastAPI, Query
from prisma import Prisma

app = FastAPI()
db = Prisma()


@app.get("/spend/logs")
async def spend_logs(api_key: str = Query(...)):
    sql = "SELECT * FROM spend_logs WHERE api_key = '" + api_key + "'"
    rows = await db.query_raw(query=sql)
    return {"count": len(rows)}
