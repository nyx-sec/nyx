import { Repository as Records } from "typeorm";
import { InjectRepository as ProvideRecords } from "@nestjs/typeorm";
import type { Request } from "express";

class Album {}
export class Catalog {
    constructor(@ProvideRecords(Album) private records: Records<Album>) {}

    list(req: Request) {
        return this.records.query("select * from albums order by " + req.query.sort);
    }

    named(req: Request) {
        return this.records.query("select * from albums where title = $1", [req.query.title]);
    }
}
