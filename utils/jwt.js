var jwt = require('jsonwebtoken');
const logger = require('./logger')

var token = jwt.sign(process.env.ACCESS_TOKEN_SECRET, 'your_jwt_secret');

function generateToken(payload){
    const secret = ensureToken()
    return jwt.sign(payload, secret, { expiresIn: '60s' });
}

function verifyToken(token){
    const secret = ensureToken()
    try {
        return jwt.verify(token, secret);
    } catch (error) {
        logger.error(`Failed to verify JWT: ${error.message}`);
        return null;
    }
}   

function ensureToken(){
    if (!process.env.ACCESS_TOKEN_SECRET) {
        logger.error('ACCESS_TOKEN_SECRET is not defined');
        throw new Error('ACCESS_TOKEN_SECRET is not defined');
    }
    return process.env.ACCESS_TOKEN_SECRET;
}

function authenticate(req,res,next){
    const authHeader = req.headers.authorization || '';
    const token = authHeader.split(' ')[1];
    if (!token) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    try {
        req.user = verifyToken(token);
        next();
    } catch (error) {
        logger.error(`Failed to verify JWT: ${error.message}`);
        return res.status(401).json({ error: 'Unauthorized' });
    }
}

module.exports = { generateToken, verifyToken, authenticate};