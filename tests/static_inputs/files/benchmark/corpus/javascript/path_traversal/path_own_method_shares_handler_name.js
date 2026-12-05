const fs = require('fs').promises;
const path = require('path');

// A request handler that shares its name with the class method below.
// `this.templateFor(..)` calls the class's own method, which returns the
// requested template name; that name reaches a file read.
async function templateFor(req, res) {
  try {
    res.json(await req.templates.list());
  } catch (err) {
    res.writeHead(204);
    res.end();
  }
}

class Previews {
  async show(req, res) {
    const name = this.templateFor(req.query);
    const src = await fs.readFile(path.join(__dirname, 'email-templates', `${name}.hbs`), 'utf8');
    return src;
  }

  templateFor(query) {
    return query.template;
  }
}

module.exports = {Previews, templateFor};
