var express = require('express');
var router = express.Router();
let userController = require('../controllers/users')
let { RegisterValidator, handleResultValidator, changePasswordValidator } = require('../utils/validatorHandler')
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')
let {checkLogin} = require('../utils/authHandler')
/* GET home page. */
router.post('/register', RegisterValidator, handleResultValidator, async function (req, res, next) {
    let newUser = userController.CreateAnUser(
        req.body.username,
        req.body.password,
        req.body.email,
        "69aa8360450df994c1ce6c4c"
    );
    await newUser.save()
    res.send({
        message: "dang ki thanh cong"
    })
});
router.post('/login', async function (req, res, next) {
    let { username, password } = req.body;
    let getUser = await userController.FindByUsername(username);
    if (!getUser) {
        res.status(403).send("tai khoan khong ton tai")
    } else {
        if (getUser.lockTime && getUser.lockTime > Date.now()) {
            res.status(403).send("tai khoan dang bi ban");
            return;
        }
        if (bcrypt.compareSync(password, getUser.password)) {
            await userController.SuccessLogin(getUser);
            const privateKey = fs.readFileSync(path.join(__dirname, '../private.key'), 'utf8');
            let token = jwt.sign({
                id: getUser._id
            }, privateKey, {
                expiresIn: '30d',
                algorithm: 'RS256'
            });
            res.send(token)
        } else {
            await userController.FailLogin(getUser);
            res.status(403).send("thong tin dang nhap khong dung")
        }
    }

});
router.get('/me',checkLogin,function(req,res,next){
    res.send(req.user)
})

router.post('/change-password',
    checkLogin,
    changePasswordValidator,
    handleResultValidator,
    async function (req, res, next) {
        try {
            const { oldPassword, newPassword } = req.body;
            // req.user được lấy từ middleware checkLogin
            const user = req.user;

            // So sánh mật khẩu cũ người dùng nhập với mật khẩu trong DB
            const isMatch = bcrypt.compareSync(oldPassword, user.password);

            if (!isMatch) {
                return res.status(400).send({ message: "Mật khẩu cũ không chính xác." });
            }

            // Mã hóa mật khẩu mới và cập nhật cho user
            user.password = bcrypt.hashSync(newPassword, 10); // Mã hóa với salt round là 10
            await user.save();

            res.send({ message: "Đổi mật khẩu thành công." });
        } catch (error) {
            console.error(error);
            res.status(500).send({ message: "Đã có lỗi xảy ra phía máy chủ." });
        }
    });

module.exports = router;
