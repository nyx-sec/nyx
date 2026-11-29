from fastapi import FastAPI, Query
from prisma import Prisma

app = FastAPI()
db = Prisma()


@app.get("/spend/logs")
async def spend_logs(api_key: str = Query(...)):
    sql = "SELECT * FROM spend_logs WHERE api_key = $1"
    rows = await db.query_raw(sql, api_key)
    return {"count": len(rows)}
