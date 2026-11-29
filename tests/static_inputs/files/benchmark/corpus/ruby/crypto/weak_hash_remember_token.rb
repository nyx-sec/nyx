require 'digest/md5'

class RememberMe
  # Stores an unsalted MD5 of the remember-me token.
  def remember(user, token)
    user.remember_digest = Digest::MD5.hexdigest(token)
    user.save
  end
end
