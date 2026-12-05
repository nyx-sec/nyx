const fs = require('fs').promises;
const path = require('path');

// A request handler that shares its name with the class method below.  It
// runs off the end of a try/catch.  `this.getMemberData(..)` calls the
// class's own method, which returns plain member fields, and the template
// name is a fixed literal.
async function getMemberData(req, res) {
  try {
    const member = await req.members.current(req, res);
    res.json(member);
  } catch (err) {
    res.writeHead(204);
    res.end();
  }
}

class StaffEmails {
  async notifyGift({memberId, memberEmail}) {
    const users = await this.models.User.getEmailAlertUsers('gift');
    const memberData = this.getMemberData({id: memberId, email: memberEmail});
    await this.sendToStaff({users, template: 'gift', memberData});
  }

  getMemberData(member) {
    return {email: member?.email, initials: (member?.email || '').slice(0, 2)};
  }

  async sendToStaff({users, template, memberData}) {
    for (const user of users) {
      const data = {memberData, to: user.email};
      const {html} = await this.renderEmailTemplate(template, data);
      await this.mailer.send({html});
    }
  }

  async renderHTML(templateName, data) {
    const src = await fs.readFile(path.join(__dirname, 'email-templates', `${templateName}.hbs`), 'utf8');
    const tpl = this.Handlebars.compile(Buffer.from(src).toString());
    return tpl({...data});
  }

  async renderEmailTemplate(templateName, data) {
    const html = await this.renderHTML(templateName, data);
    return {html};
  }
}

module.exports = {StaffEmails, getMemberData};
