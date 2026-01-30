// Author: TrungQuanDev | https://youtube.com/@trungquandev
import { StatusCodes } from 'http-status-codes'
import { pickUser } from '~/utils/formatters'
import { authenticator } from 'otplib'
import QRCode from 'qrcode'

// LƯU Ý: Trong ví dụ về xác thực 2 lớp Two-Factor Authentication (2FA) này thì chúng ta sẽ sử dụng nedb-promises để lưu và truy cập dữ liệu từ một file JSON. Coi như file JSON này là Database của dự án.
const Datastore = require('nedb-promises')
const UserDB = Datastore.create('src/database/users.json')
const TwoFactorSecretKeyDB = Datastore.create('src/database/2fa_secret_keys.json')
const UserSessionDB = Datastore.create('src/database/user_sessions.json')

const login = async (req, res) => {
  try {
    const user = await UserDB.findOne({ email: req.body.email })
    // Không tồn tại user
    if (!user) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'User not found!' })
      return
    }

    if (user.password !== req.body.password) {
      res.status(StatusCodes.NOT_ACCEPTABLE).json({ message: 'Wrong password!' })
      return
    }

    let resUser = pickUser(user)
    // Khi đăng nhập thành công thì tạo mới 1 phiên đăng nhập tạm thời, phiên này có is_2fa_verified = false vì mới đăng nhập bàng
    // username & password, chưa qua 2FA.
    const newUserSession = await UserSessionDB.insert({
      user_id: user._id,
      device_id: req.headers['user-agent'], // lấy userAgent của trình duyệt để định danh thiết bị và trình duyệt hiện tại của user, nó bao gồm thông tin về trình duyệt và thiết bị hiện tại là gì
      is_2fa_verified: false, // ý chỉ phiên đăng nhập này chưa xác thực 2FA
      last_login: new Date().valueOf()
    })
    // *** Thật ra nếu kĩ thì trước khi insert phải check xem có session trong db chưa. Vì vẫn là userId đó và deviceId đó nhưng
    // nếu ngta bật nhiều tab, thì từ tab thứ 2 vẫn phải dùng session cũ mà tab đầu tiên tạo thôi ***
    resUser['is_2fa_verified'] = newUserSession.is_2fa_verified
    resUser['last_login'] = newUserSession.last_login

    res.status(StatusCodes.OK).json(resUser)
  } catch (error) {
    res.status(StatusCodes.INTERNAL_SERVER_ERROR).json(error)
  }
}

const getUser = async (req, res) => {
  try {
    const user = await UserDB.findOne({ _id: req.params.id })
    if (!user) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'User not found!' })
      return
    }

    let resUser = pickUser(user)
    // Nếu đã bật 2FA thì tìm kiếm session hiện tại của user theo userId và deviceId để cập nhật lại trường is_2fa_verified = true
    // cho dữ liệu của Dashboard thì sẽ không yêu cầu <Require2FA /> nữa, dưới hàm setup2FA có cập nhật rồi nhưng đấy là API đó
    // mình cần API này cơ vì API này mới là API lấy dữ liệu cho Dashboard
    if (user.require_2fa) {
      const currentUserSession = await UserSessionDB.findOne({ user_id: user._id, device_id: req.headers['user-agent'] })
      resUser['is_2fa_verified'] = currentUserSession.is_2fa_verified
      resUser['last_login'] = currentUserSession.last_login
    }
    // console.log(resUser)
    res.status(StatusCodes.OK).json(resUser)
  } catch (error) {
    res.status(StatusCodes.INTERNAL_SERVER_ERROR).json(error)
  }
}

const logout = async (req, res) => {
  try {
    const user = await UserDB.findOne({ _id: req.params.id })
    if (!user) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'User not found!' })
      return
    }

    // Xóa phiên của user trong Database > user_sessions tại đây khi đăng xuất theo userId và deviceId
    await UserSessionDB.deleteOne({ user_id: user._id, device_id: req.headers['user-agent'] })
    UserDB.compactDatafileAsync()

    res.status(StatusCodes.OK).json({ loggedOut: true })
  } catch (error) {
    res.status(StatusCodes.INTERNAL_SERVER_ERROR).json(error)
  }
}

const get2FA_QRCode = async (req, res) => {
  try {
    const user = await UserDB.findOne({ _id: req.params.id })
    if (!user) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'User not found!' })
      return
    }

    // Biến lưu trữ secret key của user
    let twoFactorSecretKeyValue = null
    // Lấy 2FA secret key của user từ Database, chia ra 2 trường hợp là đã có secret key và chưa có secret key trong DB
    const twoFactorSecretKey = await TwoFactorSecretKeyDB.findOne({ user_id: user._id })
    if (!twoFactorSecretKey) {
      // Nếu chưa có secret key của user này thì tạo mới 1 cái
      const newTwoFactorSecretKey = await TwoFactorSecretKeyDB.insert({
        user_id: user._id,
        value: authenticator.generateSecret() // 1 hàm của otplib dùng để tạo 1 random secret key mới, đúng chuẩn
      })
      twoFactorSecretKeyValue = newTwoFactorSecretKey.value
    } else {
      // Ngược lại nếu đã có thì lấy ra dùng thôi
      twoFactorSecretKeyValue = twoFactorSecretKey.value
    }
    // Tạo OTP Token
    const otpAuthToken = authenticator.keyuri(user.username, '2FA-Demo nhat', twoFactorSecretKeyValue)
    // console.log(otpAuthToken)

    // Tạo ảnh QR Code từ OTP Token để gửi về cho client
    const QRCodeImageUrl = await QRCode.toDataURL(otpAuthToken)

    res.status(StatusCodes.OK).json({ qrcode: QRCodeImageUrl })
  } catch (error) {
    res.status(StatusCodes.INTERNAL_SERVER_ERROR).json(error)
  }
}

const setup2FA = async (req, res) => {
  try {
    // B1: kiểm tra user có tồn tại không
    const user = await UserDB.findOne({ _id: req.params.id })
    if (!user) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'User not found!' })
      return
    }

    // B2: chuẩn bị secretkey và otpToken để tí nữa verify token xem token chính xác hay không
    // Lấy secret key 2FA của user từ Database
    const twoFactorSecretKey = await TwoFactorSecretKeyDB.findOne({ user_id: user._id })
    // Đến tầm này mà còn ko có secret key thì lỗi mịa rồi
    if (!twoFactorSecretKey) {
      res.status(StatusCodes.NOT_FOUND).json({ message: '2FA Secret Key not found!' })
      return
    }
    // Nếu user đã có secret key thì kiểm tra OTP Token mà người dùng gửi lên
    const clientOtpToken = req.body.otpToken
    if (!clientOtpToken) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'OTP Token not found!' })
      return
    }

    // B3: verify token
    const isValid = authenticator.verify({ token: clientOtpToken, secret: twoFactorSecretKey.value, window: 2880 })
    if (!isValid) {
      res.status(StatusCodes.BAD_REQUEST).json({ message: 'Invalid OTP Token!' })
      return
    }

    // Nếu OTP Token hợp lễ thì nghĩa là user đã xác thực thành công 2FA, tiếp theo sẽ cập nhật lại trường chỉ định 2fa có được
    // user bật hay không, ban đầu là tắt nhưng bây giờ bật lên được rồi
    const updatedUser = await UserDB.update({ _id: user._id }, { $set: { require_2fa: true } }, { returnUpdatedDocs: true })
    // Cái compactDatafileAsync() này giúp loại bỏ bản ghi cũ và giữ lại bản ghi mới, nếu ko chạy cái này thì trong DB
    // sẽ có cả bản ghi cũ và bản ghi mới, vậy thì dở hơi
    // Cái này chỉ Nedb cần, các cơ sở dữ liệu chuẩn chỉnh như MySQL, MongoDB, PostgreSQL, blabla thì không cần
    UserDB.compactDatafileAsync()

    // Tiếp theo thì tùy vào yêu cầu dự án mà sẽ giữ phiên đăng nhập của user hoặc đá user ra ngoài bắt login lại
    // Ở đây chúng ta sẽ giữ phiên đăng nhập của user như Google đang làm, trừ khi user logout hoặc đăng nhập trên thiết bị khác mới phải login lại
    // Login những lần tiếp theo khi đã bật 2FA thì sẽ thêm 1 bước xác thực 2FA nữa
    // * Vì user lúc này mới bật 2FA nên chúng ta sẽ tạo mới 1 phiên đăng nhập hợp lệ cho user với định danh trình duyệt hiện tại.

    const updatedUserSession = await UserSessionDB.update(
      { user_id: user._id, device_id: req.headers['user-agent'] },
      { $set: { is_2fa_verified: true } },
      { returnUpdatedDocs: true }
    )
    UserSessionDB.compactDatafileAsync()

    // Cuối cùng là trả về dữ liệu cần thiết cho FE
    res.status(StatusCodes.OK).json({
      ...pickUser(updatedUser),
      is_2fa_verified: updatedUserSession.is_2fa_verified,
      last_login: updatedUserSession.last_login
    })

  } catch (error) {
    res.status(StatusCodes.INTERNAL_SERVER_ERROR).json(error)
  }
}

const verify2FA = async (req, res) => {
  try {
    // B1: kiểm tra user có tồn tại không
    const user = await UserDB.findOne({ _id: req.params.id })
    if (!user) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'User not found!' })
      return
    }

    // B2: chuẩn bị secretkey và otpToken để tí nữa verify token xem token chính xác hay không
    // Lấy secret key 2FA của user từ Database
    const twoFactorSecretKey = await TwoFactorSecretKeyDB.findOne({ user_id: user._id })
    // Đến tầm này mà còn ko có secret key thì lỗi mịa rồi
    if (!twoFactorSecretKey) {
      res.status(StatusCodes.NOT_FOUND).json({ message: '2FA Secret Key not found!' })
      return
    }
    // Nếu user đã có secret key thì kiểm tra OTP Token mà người dùng gửi lên
    const clientOtpToken = req.body.otpToken
    if (!clientOtpToken) {
      res.status(StatusCodes.NOT_FOUND).json({ message: 'OTP Token not found!' })
      return
    }

    // B3: verify token
    const isValid = authenticator.verify({ token: clientOtpToken, secret: twoFactorSecretKey.value, window: 2880 })
    if (!isValid) {
      res.status(StatusCodes.BAD_REQUEST).json({ message: 'Invalid OTP Token!' })
      return
    }

    // B4: Đi qua hết các bước trên thì nghĩa là token hợp lệ, user đã xác thực 2FA thành công, giờ thì cập nhật is_2fa_verified = true
    const updatedUserSession = await UserSessionDB.update(
      { user_id: user._id, device_id: req.headers['user-agent'] },
      { $set: { is_2fa_verified: true } },
      { returnUpdatedDocs: true }
    )
    UserSessionDB.compactDatafileAsync()

    // B5: Trả về dữ liệu cần thiết cho FE
    res.status(StatusCodes.OK).json({
      ...pickUser(user),
      is_2fa_verified: updatedUserSession.is_2fa_verified,
      last_login: user.last_login
    })

  } catch (error) {
    res.status(StatusCodes.INTERNAL_SERVER_ERROR).json(error)
  }
}

export const userController = {
  login,
  getUser,
  logout,
  get2FA_QRCode,
  setup2FA,
  verify2FA
}
